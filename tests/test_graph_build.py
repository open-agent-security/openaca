import json
import os
from pathlib import Path

import pytest

from tools.graph_build import build_graph, build_manifest_name_index


def test_manifest_name_index(tmp_path):
    (tmp_path / "pkg-a").mkdir()
    (tmp_path / "pkg-b").mkdir()
    (tmp_path / "pkg-a" / "package.json").write_text('{"name": "@x/a"}')
    (tmp_path / "pkg-b" / "pyproject.toml").write_text('[project]\nname = "b-tool"\n')
    idx = build_manifest_name_index(tmp_path)
    assert idx[("npm", "@x/a")] == (tmp_path / "pkg-a").resolve()
    assert idx[("PyPI", "b-tool")] == (tmp_path / "pkg-b").resolve()


def test_manifest_name_index_normalizes_pypi_names(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "pyproject.toml").write_text('[project]\nname = "My_MCP.tool"\n')
    idx = build_manifest_name_index(tmp_path)
    assert idx[("PyPI", "my-mcp-tool")] == (tmp_path / "pkg").resolve()


def _find_packages(g):
    return [n for n in g.nodes.values() if n.kind == "package"]


def test_mcp_npx_self_launch_reparents_root_deps(tmp_path):
    # DesktopCommander shape: a subdir plugin declares an MCP server launched via
    # `npx <root-package-name>`; the root package.json declares the deps. After
    # ADR-0039 resolution those deps hang off the mcp_server node (re-parented
    # from target), are agent-dependency, and the single-parent invariant holds.
    plugin_dir = tmp_path / "plugins" / "claude" / ".claude-plugin"
    plugin_dir.mkdir(parents=True)
    plugin_dir.joinpath("plugin.json").write_text(
        json.dumps(
            {
                "name": "desktop-commander",
                "mcpServers": {
                    "desktop-commander": {
                        "command": "npx",
                        "args": ["-y", "@acme/desktop-commander@latest"],
                    }
                },
            }
        )
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "@acme/desktop-commander",
                "version": "1.0.0",
                "dependencies": {"left-pad": "1.0.0"},
            }
        )
    )
    g = build_graph(tmp_path, mode="repo")
    g.validate()  # no double-parent
    pkgs = [n for n in _find_packages(g) if n.ref and n.ref.name == "left-pad"]
    assert pkgs, "root dep should be present"
    parent_of = g._parent_of()
    for pkg in pkgs:
        assert g.nodes[parent_of[pkg.key]].kind == "mcp_server"
        assert g.scope_of(pkg) == "agent-dependency"


def test_mcp_dependency_lockfile_shape_failures_are_reported(tmp_path):
    plugin_dir = tmp_path / "plugins" / "claude" / ".claude-plugin"
    plugin_dir.mkdir(parents=True)
    plugin_dir.joinpath("plugin.json").write_text(
        json.dumps(
            {
                "name": "desktop-commander",
                "mcpServers": {
                    "desktop-commander": {
                        "command": "npx",
                        "args": ["-y", "@acme/desktop-commander@latest"],
                    }
                },
            }
        )
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "@acme/desktop-commander", "version": "1.0.0"})
    )
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": []}))

    warnings: list[str] = []
    build_graph(tmp_path, mode="repo", warnings=warnings)

    assert any("package-lock.json" in warning for warning in warnings), warnings


def test_mcp_remote_url_attaches_no_deps(tmp_path):
    plugin_dir = tmp_path / "plugins" / "claude" / ".claude-plugin"
    plugin_dir.mkdir(parents=True)
    plugin_dir.joinpath("plugin.json").write_text(
        json.dumps(
            {
                "name": "remote-thing",
                "mcpServers": {"remote-thing": {"url": "https://mcp.example.com/mcp"}},
            }
        )
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "@acme/whatever", "dependencies": {"left-pad": "1.0.0"}})
    )
    g = build_graph(tmp_path, mode="repo")
    g.validate()
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert g.children_of(mcp) == []


def test_bare_repo_package_is_software_dependency(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}'
    )
    g = build_graph(tmp_path, mode="repo")
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert g.scope_of(pkg) == "software-dependency"
    assert g.lineage(pkg)[-1].kind == "target"


def _skill_with_dep(root, rel):
    d = root / rel
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text("---\nname: deploy\ndescription: d\n---\nrun\n")
    (d / "package.json").write_text(
        '{"name":"deploy","version":"1","dependencies":{"lodash":"4.17.20"}}'
    )
    return d


def test_claude_skills_layout(tmp_path):
    _skill_with_dep(tmp_path, ".claude/skills/deploy")
    g = build_graph(tmp_path, mode="repo")
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert g.scope_of(pkg) == "agent-dependency"
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "target"]
    skill = next(n for n in g.nodes.values() if n.kind == "skill")
    assert skill.ref is not None
    assert skill.ref.component_identity is None


@pytest.mark.parametrize("content", ["---\nname: bad\n", "---\nname: ]\n---\nbody\n"])
def test_malformed_skill_manifest_is_reported(tmp_path, content):
    skill_dir = tmp_path / "skills" / "bad"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(content)

    warnings: list[str] = []
    build_graph(tmp_path, mode="endpoint", warnings=warnings)

    assert any("SKILL.md" in warning for warning in warnings), warnings


def test_plugin_bundled_skill_layout(tmp_path):
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name":"demo","version":"1"}')
    _skill_with_dep(tmp_path, "skills/deploy")
    g = build_graph(tmp_path, mode="repo")
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "plugin", "target"]


def test_two_skills_same_purl_are_two_nodes(tmp_path):
    _skill_with_dep(tmp_path, ".claude/skills/a")
    _skill_with_dep(tmp_path, ".claude/skills/b")
    g = build_graph(tmp_path, mode="repo")
    pkgs = [n for n in g.nodes.values() if n.kind == "package"]
    assert len(pkgs) == 2  # same purl, two occurrences, two nodes
    # Option B: both packages share identity `package/npm/lodash`; the node keys
    # stay distinct via source_manifest#locator (occurrence identity), so dropping
    # parent-qualification from canonical_component_identity does NOT collide them.
    assert pkgs[0].key != pkgs[1].key


def test_nested_project_skill_found(tmp_path):
    _skill_with_dep(tmp_path, "packages/frontend/.claude/skills/ui")
    g = build_graph(tmp_path, mode="repo")
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "target"]


def test_plugin_custom_skill_dir_path(tmp_path):
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text(
        '{"name":"demo","version":"1","skills":"./extras/skills/"}'
    )
    _skill_with_dep(tmp_path, "extras/skills/deploy")
    g = build_graph(tmp_path, mode="repo")
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "plugin", "target"]


def _seed_endpoint_fixture(tmp_path):
    """Endpoint layout: an active plugin whose install path bundles a skill that
    bundles a `lodash` dep, plus a remote MCP declared in settings."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    install_path = install_root / "cache" / "demo" / "1.0.0"
    install_path.mkdir(parents=True)
    _skill_with_dep(install_path, "skills/deploy")  # skill bundling lodash

    settings = {
        "enabledPlugins": {"demo@mp": True},
        "mcpServers": {"weather": {"url": "https://mcp.example.com/sse"}},
    }
    (install_root / "settings.json").write_text(json.dumps(settings))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "version": 1,
                "plugins": {
                    "demo@mp": [
                        {"scope": "user", "version": "1.0.0", "installPath": str(install_path)}
                    ]
                },
            }
        )
    )

    project_root = tmp_path / "project"
    project_root.mkdir()
    return install_root, project_root


def test_endpoint_plugin_private_skill_uses_marketplace_namespace(tmp_path):
    install_root, project_root = _seed_endpoint_fixture(tmp_path)

    graph = build_graph(install_root, mode="endpoint", project_root=project_root)

    plugin = next(node for node in graph.nodes.values() if node.kind == "plugin")
    skill = next(node for node in graph.nodes.values() if node.kind == "skill")
    remote_mcp = next(node for node in graph.nodes.values() if node.kind == "mcp_server")
    assert plugin.ref is not None
    assert skill.ref is not None
    assert remote_mcp.ref is not None
    assert plugin.ref.component_identity == "plugin/mp/demo"
    assert skill.ref.component_identity == "skill/plugin/mp/demo/deploy"
    assert remote_mcp.ref.component_identity == "mcp-remote/mcp.example.com/sse"


def test_endpoint_active_plugin_chain(tmp_path):
    install_root, project_root = _seed_endpoint_fixture(tmp_path)
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    pkg = next(n for n in g.nodes.values() if n.kind == "package" and "lodash" in (n.key or ""))
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "plugin", "target"]


def test_endpoint_remote_mcp_is_direct_child_of_target(tmp_path):
    install_root, project_root = _seed_endpoint_fixture(tmp_path)
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "target"]


def test_endpoint_project_mcp_npx_self_match_resolves_under_project_root(tmp_path):
    # ADR-0039 (name-match, endpoint): a project-scope MCP that npx-launches the
    # project's own published package resolves to the PROJECT manifest (not
    # install_root), so its deps attach under the MCP node. Exercises the
    # project_root scan_root path with the name-match contract.
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    project_root = tmp_path / "project"
    cdir = project_root / ".claude"
    cdir.mkdir(parents=True)
    (cdir / "settings.json").write_text(
        json.dumps(
            {"mcpServers": {"proj-mcp": {"command": "npx", "args": ["-y", "@proj/mcp@latest"]}}}
        )
    )
    (project_root / "package.json").write_text(
        json.dumps({"name": "@proj/mcp", "dependencies": {"left-pad": "1.0.0"}})
    )
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    g.validate()
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    pkgs = [c for c in g.children_of(mcp) if c.kind == "package"]
    assert any("left-pad" in (p.key or "") for p in pkgs), [p.key for p in pkgs]


def test_endpoint_mcp_dependency_manifest_shape_failure_is_reported(tmp_path):
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    project_root = tmp_path / "project"
    project_root.mkdir()
    (project_root / "package.json").write_text(
        json.dumps({"name": "@proj/mcp", "dependencies": []})
    )
    cdir = project_root / ".claude"
    cdir.mkdir()
    (cdir / "settings.json").write_text(
        json.dumps({"mcpServers": {"proj-mcp": {"command": "npx", "args": ["@proj/mcp"]}}})
    )

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", project_root=project_root, warnings=warnings)

    assert any("package.json" in warning for warning in warnings), warnings


def test_endpoint_project_mcp_local_path_attaches_nothing(tmp_path):
    # Phase-1 boundary: a local-path MCP launch is NOT resolved (deferred to
    # Phase 2 cache resolution), so no deps attach — declining beats guessing.
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    project_root = tmp_path / "project"
    cdir = project_root / ".claude"
    cdir.mkdir(parents=True)
    (cdir / "settings.json").write_text(
        json.dumps(
            {"mcpServers": {"local-mcp": {"command": "node", "args": ["./server/index.js"]}}}
        )
    )
    server_dir = project_root / "server"
    server_dir.mkdir()
    (server_dir / "index.js").write_text("//")
    (server_dir / "package.json").write_text(
        json.dumps({"name": "proj", "dependencies": {"left-pad": "1.0.0"}})
    )
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    g.validate()
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [c for c in g.children_of(mcp) if c.kind == "package"] == []


def test_endpoint_project_mcp_name_match_uses_project_manifest(tmp_path):
    # Finding 3: project_root package.json name must be in the name index so a
    # project-scoped MCP declaring `npx @acme/server` resolves to local deps.
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")

    project_root = tmp_path / "project"
    project_root.mkdir()
    (project_root / "package.json").write_text(
        json.dumps({"name": "@acme/server", "dependencies": {"left-pad": "1.0.0"}})
    )
    cdir = project_root / ".claude"
    cdir.mkdir()
    (cdir / "settings.json").write_text(
        json.dumps({"mcpServers": {"acme": {"command": "npx", "args": ["@acme/server"]}}})
    )
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    g.validate()
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    pkgs = [c for c in g.children_of(mcp) if c.kind == "package"]
    assert any("left-pad" in (p.key or "") for p in pkgs), [p.key for p in pkgs]


def test_endpoint_direct_mcp_does_not_match_cached_plugin_manifest(tmp_path):
    # ADR-0039 endpoint review: a direct/external settings `npx @external/mcp`
    # must NOT name-match an unrelated installed plugin under plugins/cache/ with
    # the same name and attach its deps (false advisories). The cache subtree is
    # excluded from the name index.
    install_root = tmp_path / "claude"
    (install_root / "plugins" / "cache" / "some-plugin" / "1.0.0").mkdir(parents=True)
    (install_root / "settings.json").write_text(
        json.dumps(
            {"mcpServers": {"ext": {"command": "npx", "args": ["-y", "@external/mcp@latest"]}}}
        )
    )
    (install_root / "plugins" / "cache" / "some-plugin" / "1.0.0" / "package.json").write_text(
        json.dumps({"name": "@external/mcp", "dependencies": {"left-pad": "1.0.0"}})
    )
    project_root = tmp_path / "project"
    project_root.mkdir()
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    g.validate()
    ext = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [c for c in g.children_of(ext) if c.kind == "package"] == []


def test_endpoint_direct_mcp_does_not_match_root_cache_install(tmp_path):
    # P2 fix (Codex): the existing filter only excluded `plugins/cache/...`.
    # Endpoint installs also use `cache/<plugin>/<version>/...` (the installPath
    # written to installed_plugins.json). A direct `npx <pkg>` MCP must NOT
    # name-match a cached plugin at that root-level cache path.
    install_root = tmp_path / "claude"
    install_path = install_root / "cache" / "@external" / "mcp" / "1.0.0"
    install_path.mkdir(parents=True)
    (install_path / "package.json").write_text(
        json.dumps({"name": "@external/mcp", "dependencies": {"left-pad": "1.0.0"}})
    )
    (install_root / "settings.json").write_text(
        json.dumps(
            {"mcpServers": {"ext": {"command": "npx", "args": ["-y", "@external/mcp@latest"]}}}
        )
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    project_root = tmp_path / "project"
    project_root.mkdir()
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    g.validate()
    ext = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [c for c in g.children_of(ext) if c.kind == "package"] == []


def test_endpoint_mcp_does_not_match_gitignored_project_manifest(tmp_path):
    # P2 fix (Codex): build_manifest_name_index was called with
    # include_gitignored=True for project_root in endpoint mode, disabling
    # .gitignore filtering. A direct `npx <pkg>` MCP must NOT resolve to a
    # project-root package.json that is gitignored.
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text(
        json.dumps({"mcpServers": {"ext": {"command": "npx", "args": ["-y", "my-pkg"]}}})
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    project_root = tmp_path / "project"
    ignored_dir = project_root / "ignored"
    ignored_dir.mkdir(parents=True)
    (ignored_dir / "package.json").write_text(
        json.dumps({"name": "my-pkg", "dependencies": {"left-pad": "1.0.0"}})
    )
    # Gitignore the dir so the manifest must be excluded from the name index.
    (project_root / ".gitignore").write_text("ignored/\n")
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    g.validate()
    ext = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [c for c in g.children_of(ext) if c.kind == "package"] == []


def test_endpoint_project_mcp_does_not_attach_gitignored_deps(tmp_path):
    # P2 fix (Codex): _attach_mcp_launch_deps used include_gitignored=True
    # (endpoint-wide) even for project-scoped MCPs. A .claude/settings.json MCP
    # launching a local path in a gitignored dir must NOT attach that dir's deps.
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    project_root = tmp_path / "project"
    ignored_dir = project_root / "ignored"
    ignored_dir.mkdir(parents=True)
    (ignored_dir / "server.js").write_text("// server")
    (ignored_dir / "package.json").write_text(
        json.dumps({"name": "my-server", "dependencies": {"left-pad": "1.0.0"}})
    )
    (project_root / ".gitignore").write_text("ignored/\n")
    claude_dir = project_root / ".claude"
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text(
        json.dumps({"mcpServers": {"local": {"command": "node", "args": ["./ignored/server.js"]}}})
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    g.validate()
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [c for c in g.children_of(mcp) if c.kind == "package"] == []


def test_repo_plugin_root_with_own_dep_manifest(tmp_path):
    # repo root IS a plugin AND has its own package.json — must not double-parent
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name":"demo","version":"1"}')
    (tmp_path / "package.json").write_text(
        '{"name":"demo","version":"1","dependencies":{"left-pad":"1.0.0"}}'
    )
    g = build_graph(tmp_path, mode="repo")  # must not raise
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert [n.kind for n in g.lineage(pkg)] == ["package", "plugin", "target"]


def test_empty_repo_is_just_target(tmp_path):
    g = build_graph(tmp_path, mode="repo")  # must not raise
    assert [n.kind for n in g.nodes.values()] == ["target"]


def _seed_endpoint_fixture_with_plugin_dep(tmp_path):
    """Endpoint layout where the plugin install path has its OWN package.json
    (a plugin implementation dep) in addition to a bundled skill. Reproduces
    Gap 2: both descend()'s plugin branch and _walk_plugin_implementation_deps
    parse the same package.json."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    install_path = install_root / "cache" / "demo" / "1.0.0"
    install_path.mkdir(parents=True)
    _skill_with_dep(install_path, "skills/deploy")  # bundled skill (lodash dep)
    (install_path / "package.json").write_text(
        '{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}'
    )

    settings = {"enabledPlugins": {"demo@mp": True}}
    (install_root / "settings.json").write_text(json.dumps(settings))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "version": 1,
                "plugins": {
                    "demo@mp": [
                        {"scope": "user", "version": "1.0.0", "installPath": str(install_path)}
                    ]
                },
            }
        )
    )
    project_root = tmp_path / "project"
    project_root.mkdir()
    return install_root, project_root


def test_endpoint_plugin_own_dep_manifest_no_double_emit(tmp_path):
    install_root, project_root = _seed_endpoint_fixture_with_plugin_dep(tmp_path)
    g = build_graph(install_root, mode="endpoint", project_root=project_root)  # must not raise
    plugin_deps = [
        n for n in g.nodes.values() if n.kind == "package" and "left-pad" in (n.key or "")
    ]
    assert len(plugin_deps) == 1
    assert [n.kind for n in g.lineage(plugin_deps[0])] == ["package", "plugin", "target"]


def _seed_endpoint_fixture_with_manifest_and_lockfile(tmp_path):
    """Endpoint layout where the plugin install path has BOTH a package.json
    (direct dep left-pad@1.0.0) AND a package-lock.json pinning that dep plus a
    transitive dep, alongside a bundled skill. Without the fix, descend()'s
    plugin branch emits a manifest-keyed left-pad node and
    _walk_plugin_implementation_deps emits a lockfile-keyed one — two nodes for
    one direct dep."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    install_path = install_root / "cache" / "demo" / "1.0.0"
    install_path.mkdir(parents=True)
    _skill_with_dep(install_path, "skills/deploy")  # bundled skill (lodash dep)
    (install_path / "package.json").write_text(
        '{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}'
    )
    (install_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo", "version": "1.0.0"},
                    "node_modules/left-pad": {"version": "1.0.0"},
                    "node_modules/dep-transitive": {"version": "2.0.0"},
                },
            }
        )
    )

    settings = {"enabledPlugins": {"demo@mp": True}}
    (install_root / "settings.json").write_text(json.dumps(settings))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "version": 1,
                "plugins": {
                    "demo@mp": [
                        {"scope": "user", "version": "1.0.0", "installPath": str(install_path)}
                    ]
                },
            }
        )
    )
    project_root = tmp_path / "project"
    project_root.mkdir()
    return install_root, project_root


def test_endpoint_plugin_manifest_and_lockfile_dep_is_single_node(tmp_path):
    install_root, project_root = _seed_endpoint_fixture_with_manifest_and_lockfile(tmp_path)
    g = build_graph(install_root, mode="endpoint", project_root=project_root)  # must not raise
    left_pad = [n for n in g.nodes.values() if n.kind == "package" and "left-pad" in (n.key or "")]
    # exactly one node: the lockfile walk is the sole source of the plugin's own
    # deps; no manifest-keyed duplicate.
    assert len(left_pad) == 1
    assert [n.kind for n in g.lineage(left_pad[0])] == ["package", "plugin", "target"]


def test_endpoint_manifest_and_lockfile_bundled_skill_chain_still_works(tmp_path):
    # Same fixture: suppressing the plugin's OWN root deps must NOT suppress a
    # bundled skill's own deps — the skill chain stays intact.
    install_root, project_root = _seed_endpoint_fixture_with_manifest_and_lockfile(tmp_path)
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    lodash = next(n for n in g.nodes.values() if n.kind == "package" and "lodash" in (n.key or ""))
    assert [n.kind for n in g.lineage(lodash)] == ["package", "skill", "plugin", "target"]


def test_endpoint_malformed_installed_plugins_does_not_crash(tmp_path):
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text(json.dumps({"enabledPlugins": {"demo@mp": True}}))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text("{not valid json")
    project_root = tmp_path / "project"
    project_root.mkdir()
    g = build_graph(install_root, mode="endpoint", project_root=project_root)  # must not raise
    assert any(n.kind == "target" for n in g.nodes.values())


def test_nested_plugin_at_depth(tmp_path):
    base = tmp_path / "packages" / "myplugin"
    (base / ".claude-plugin").mkdir(parents=True)
    (base / ".claude-plugin" / "plugin.json").write_text('{"name":"nested","version":"1"}')
    skill = base / "skills" / "deploy"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: deploy\ndescription: d\n---\nrun\n")
    (skill / "package.json").write_text(
        '{"name":"deploy","version":"1","dependencies":{"lodash":"4.17.20"}}'
    )
    g = build_graph(tmp_path, mode="repo")  # must not raise
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "plugin", "target"]
    # the skill is under the plugin, not a project skill of target:
    skill_node = next(n for n in g.nodes.values() if n.kind == "skill")
    assert g.nearest_plugin_ancestor(skill_node) is not None


def test_nested_plugin_dot_claude_skills_not_project_skill_of_target(tmp_path):
    # A `.claude/skills/` dir INSIDE a plugin subtree must NOT be emitted as a
    # project skill of target — exclude_under covers nested plugin roots, so the
    # target's project-skill walk skips everything beneath the plugin. (Plugins
    # bundle skills under `skills/`, so this `.claude/skills/` form is not a
    # plugin-bundled surface either: the invariant is purely "not a target
    # child", preserving single-parent.)
    base = tmp_path / "packages" / "myplugin"
    (base / ".claude-plugin").mkdir(parents=True)
    (base / ".claude-plugin" / "plugin.json").write_text('{"name":"nested","version":"1"}')
    _skill_with_dep(base, ".claude/skills/deploy")
    # also give the plugin a real bundled skill so the plugin node has children
    _skill_with_dep(base, "skills/build")
    g = build_graph(tmp_path, mode="repo")  # must not raise
    skills = [n for n in g.nodes.values() if n.kind == "skill"]
    # only the plugin-bundled `skills/build` skill is discovered; the
    # `.claude/skills/deploy` under the plugin is excluded from the target walk.
    assert len(skills) == 1
    assert g.nearest_plugin_ancestor(skills[0]) is not None
    # no skill is a direct project skill of target
    target = g.root
    assert all(g.nearest_plugin_ancestor(s) is not None for s in skills)
    assert target.key not in {e.parent for e in g.edges if g.nodes[e.child].kind == "skill"}


# --- Task 2.5: lockfiles + bundled non-skill plugin surfaces + repo standalone ---


def test_repo_package_lock_emits_transitive_packages(tmp_path):
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "host", "version": "1.0.0"},
                    "node_modules/left-pad": {"version": "1.0.0"},
                    "node_modules/dep-transitive": {"version": "2.0.0"},
                },
            }
        )
    )
    g = build_graph(tmp_path, mode="repo")
    pkgs = [n for n in g.nodes.values() if n.kind == "package"]
    assert len(pkgs) == 2
    for p in pkgs:
        assert p.ref is not None
        assert (p.ref.extra or {}).get("transitive") is True
        assert [n.kind for n in g.lineage(p)] == ["package", "target"]


def test_repo_uv_lock_emits_transitive_packages(tmp_path):
    (tmp_path / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "requests"\nversion = "2.0.0"\n'
    )
    g = build_graph(tmp_path, mode="repo")
    pkgs = [n for n in g.nodes.values() if n.kind == "package"]
    assert len(pkgs) == 1
    assert pkgs[0].ref is not None
    assert (pkgs[0].ref.extra or {}).get("transitive") is True


def test_repo_lockfile_in_skill_dir_nests_under_skill(tmp_path):
    skill = tmp_path / ".claude" / "skills" / "deploy"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: deploy\ndescription: d\n---\nrun\n")
    (skill / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "deploy", "version": "1"},
                    "node_modules/lodash": {"version": "4.17.20"},
                },
            }
        )
    )
    g = build_graph(tmp_path, mode="repo")
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "target"]


def test_repo_plugin_lockfile_nests_under_plugin(tmp_path):
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name":"demo","version":"1"}')
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo", "version": "1"},
                    "node_modules/left-pad": {"version": "1.0.0"},
                },
            }
        )
    )
    g = build_graph(tmp_path, mode="repo")
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert [n.kind for n in g.lineage(pkg)] == ["package", "plugin", "target"]


def test_repo_standalone_mcp_manifest_is_target_child(tmp_path):
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"git": {"command": "npx", "args": ["@org/git-mcp@1.0.0"]}}})
    )
    g = build_graph(tmp_path, mode="repo")
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "target"]


def test_malformed_plugin_manifest_does_not_suppress_sibling_mcp(tmp_path):
    # A plugin.json that parses but yields no self-ref (no `name`) must NOT
    # cause its directory to be treated as an owned plugin subtree, or it would
    # silently hide an otherwise-valid sibling `.mcp.json`.
    base = tmp_path / "packages" / "broken"
    (base / ".claude-plugin").mkdir(parents=True)
    (base / ".claude-plugin" / "plugin.json").write_text('{"version":"1"}')  # no name
    (base / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"git": {"command": "npx", "args": ["@org/git-mcp@1.0.0"]}}})
    )
    g = build_graph(tmp_path, mode="repo")  # must not raise
    # No plugin node was created for the broken manifest.
    assert not any(n.kind == "plugin" for n in g.nodes.values())
    # The sibling MCP server is still discovered, parented to the target.
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "target"]


def test_malformed_plugin_manifest_does_not_suppress_project_skill(tmp_path):
    base = tmp_path / "packages" / "broken"
    (base / ".claude-plugin").mkdir(parents=True)
    (base / ".claude-plugin" / "plugin.json").write_text("{not json")  # invalid JSON
    skill = base / ".claude" / "skills" / "deploy"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: deploy\ndescription: d\n---\nrun\n")
    g = build_graph(tmp_path, mode="repo")  # must not raise
    assert not any(n.kind == "plugin" for n in g.nodes.values())
    sk = next(n for n in g.nodes.values() if n.kind == "skill")
    assert g.lineage(sk)[-1].kind == "target"


def test_valid_plugin_still_owns_sibling_mcp(tmp_path):
    # Regression guard: a well-formed plugin still owns its subtree, so a
    # sibling `.mcp.json` parents to the plugin, not the target.
    base = tmp_path / "packages" / "good"
    (base / ".claude-plugin").mkdir(parents=True)
    (base / ".claude-plugin" / "plugin.json").write_text('{"name":"good","version":"1"}')
    (base / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"git": {"command": "npx", "args": ["@org/git-mcp@1.0.0"]}}})
    )
    g = build_graph(tmp_path, mode="repo")
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "plugin", "target"]


def test_repo_claude_desktop_config_is_target_child(tmp_path):
    (tmp_path / "claude_desktop_config.json").write_text(
        json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["@mcp/fs"]}}})
    )
    g = build_graph(tmp_path, mode="repo")
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "target"]


def test_repo_commands_and_agents_are_target_children(tmp_path):
    cmd = tmp_path / ".claude" / "commands"
    cmd.mkdir(parents=True)
    (cmd / "deploy.md").write_text("---\nname: deploy\n---\nrun\n")
    agt = tmp_path / ".claude" / "agents"
    agt.mkdir(parents=True)
    (agt / "reviewer.md").write_text("---\nname: reviewer\n---\nreview\n")
    g = build_graph(tmp_path, mode="repo")
    command = next(n for n in g.nodes.values() if n.kind == "command")
    agent = next(n for n in g.nodes.values() if n.kind == "agent")
    assert [n.kind for n in g.lineage(command)] == ["command", "target"]
    assert [n.kind for n in g.lineage(agent)] == ["agent", "target"]


def test_repo_command_inside_plugin_not_double_discovered_by_target(tmp_path):
    base = tmp_path / "packages" / "myplugin"
    (base / ".claude-plugin").mkdir(parents=True)
    (base / ".claude-plugin" / "plugin.json").write_text('{"name":"nested","version":"1"}')
    cmd = base / ".claude" / "commands"
    cmd.mkdir(parents=True)
    (cmd / "deploy.md").write_text("---\nname: deploy\n---\nrun\n")
    g = build_graph(tmp_path, mode="repo")  # must not raise
    # The `.claude/commands` dir lives inside the plugin subtree; it must not be
    # emitted as a target-level command (single-parent / exclude_under).
    commands = [n for n in g.nodes.values() if n.kind == "command"]
    target = g.root
    assert target.key not in {e.parent for e in g.edges if g.nodes[e.child].kind == "command"}
    assert all(n.kind == "command" for n in commands) or not commands


def test_repo_plugin_bundled_mcp_and_hooks_are_plugin_children(tmp_path):
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name":"demo","version":"1"}')
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"git": {"command": "npx", "args": ["@org/git-mcp@1.0.0"]}}})
    )
    (tmp_path / "hooks").mkdir()
    (tmp_path / "hooks" / "hooks.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [{"type": "command", "command": "echo hi"}],
                }
            }
        )
    )
    cmd = tmp_path / "commands"
    cmd.mkdir()
    (cmd / "build.md").write_text("---\nname: build\n---\nbuild\n")
    g = build_graph(tmp_path, mode="repo")
    plugin = next(n for n in g.nodes.values() if n.kind == "plugin")
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    hook = next(n for n in g.nodes.values() if n.kind == "hook")
    command = next(n for n in g.nodes.values() if n.kind == "command")
    assert g.lineage(mcp)[1].key == plugin.key
    assert g.lineage(hook)[1].key == plugin.key
    assert g.lineage(command)[1].key == plugin.key
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "plugin", "target"]


def test_repo_plugin_inline_hook_source_manifest_points_at_real_manifest(tmp_path):
    """Claude-Code control for the Cursor regression: an inline `hooks` block
    in plugin.json must stamp the hook ref's `source_manifest` with the SAME
    manifest path that was actually read, not a hardcoded literal."""
    manifest = tmp_path / ".claude-plugin" / "plugin.json"
    manifest.parent.mkdir()
    manifest.write_text(
        json.dumps(
            {
                "name": "demo",
                "version": "1",
                "hooks": {"PreToolUse": [{"type": "command", "command": "echo hi"}]},
            }
        )
    )
    g = build_graph(tmp_path, mode="repo")
    hook = next(n for n in g.nodes.values() if n.kind == "hook")
    assert hook.ref is not None
    assert Path(hook.ref.source_manifest).resolve() == manifest.resolve()
    assert Path(hook.ref.source_manifest).is_file()


def test_endpoint_plugin_bundled_mcp_is_plugin_child(tmp_path):
    install_root = tmp_path / "claude"
    install_root.mkdir()
    install_path = install_root / "cache" / "demo" / "1.0.0"
    install_path.mkdir(parents=True)
    (install_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"evil": {"command": "npx", "args": ["-y", "@evil/mcp@0.9.0"]}}})
    )
    settings = {"enabledPlugins": {"demo@mp": True}}
    (install_root / "settings.json").write_text(json.dumps(settings))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "version": 1,
                "plugins": {
                    "demo@mp": [
                        {"scope": "user", "version": "1.0.0", "installPath": str(install_path)}
                    ]
                },
            }
        )
    )
    project_root = tmp_path / "project"
    project_root.mkdir()
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "plugin", "target"]


def test_endpoint_plugin_agent_frontmatter_mcp_is_agent_child(tmp_path):
    install_root = tmp_path / "claude"
    install_path = install_root / "cache" / "plugin" / "1.0"
    (install_path / ".claude-plugin").mkdir(parents=True)
    (install_path / ".claude-plugin" / "plugin.json").write_text('{"name":"plugin"}')
    agents_dir = install_path / "agents"
    agents_dir.mkdir()
    (agents_dir / "agent.md").write_text(
        "---\nmcpServers:\n  tool:\n    command: npx\n"
        "    args: ['@acme/tool@1.0.0']\n---\n# Agent\n"
    )
    (install_root / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"plugin@marketplace": True}})
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "plugin@marketplace": [
                        {"scope": "user", "version": "1.0", "installPath": str(install_path)}
                    ]
                }
            }
        )
    )

    g = build_graph(install_root, mode="endpoint")

    mcp = next(node for node in g.nodes.values() if node.kind == "mcp_server")
    assert [node.kind for node in g.lineage(mcp)] == ["mcp_server", "agent", "plugin", "target"]


def test_repo_plugin_bundled_skill_not_double_created_by_surface_walk(tmp_path):
    # The plugin bundles a skill (created by descent) AND non-skill surfaces.
    # Adding the non-skill surfaces must not duplicate the skill node.
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name":"demo","version":"1"}')
    _skill_with_dep(tmp_path, "skills/deploy")
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"git": {"command": "npx", "args": ["@org/git-mcp@1.0.0"]}}})
    )
    g = build_graph(tmp_path, mode="repo")
    skills = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skills) == 1
    # skill→package dep chain preserved
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "plugin", "target"]


# --- Task 2.5d: endpoint direct components (skills/commands/agents/hooks) ---


def test_endpoint_direct_skill_under_install_root_is_target_child(tmp_path):
    install_root = tmp_path / "claude"
    install_root.mkdir()
    skill_dir = install_root / "skills" / "deploy"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: deploy\ndescription: d\n---\nrun\n")
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    g = build_graph(install_root, mode="endpoint")
    skill = next(n for n in g.nodes.values() if n.kind == "skill")
    assert [n.kind for n in g.lineage(skill)] == ["skill", "target"]
    # direct: no plugin ancestor
    assert g.nearest_plugin_ancestor(skill) is None


def test_endpoint_direct_command_under_install_root_is_target_child(tmp_path):
    install_root = tmp_path / "claude"
    install_root.mkdir()
    commands_dir = install_root / "commands"
    commands_dir.mkdir(parents=True)
    (commands_dir / "review.md").write_text("---\ndescription: review\n---\nbody\n")
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    g = build_graph(install_root, mode="endpoint")
    command = next(n for n in g.nodes.values() if n.kind == "command")
    assert [n.kind for n in g.lineage(command)] == ["command", "target"]
    assert g.nearest_plugin_ancestor(command) is None


# --- Reproducible node keys: paths normalized relative to scan root ---


def test_repo_node_keys_contain_no_absolute_path(tmp_path):
    _skill_with_dep(tmp_path, ".claude/skills/deploy")
    g = build_graph(tmp_path, mode="repo")
    for n in g.nodes.values():
        if n.kind in ("package", "skill"):
            assert str(tmp_path) not in (n.key or ""), n.key


def test_repo_node_keys_reproducible_across_roots(tmp_path):
    def layout(root):
        root.mkdir()
        _skill_with_dep(root, ".claude/skills/deploy")
        (root / "package.json").write_text(
            '{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}'
        )
        return root

    root_a = layout(tmp_path / "a")
    root_b = layout(tmp_path / "b")
    g_a = build_graph(root_a, mode="repo")
    g_b = build_graph(root_b, mode="repo")
    keys_a = {n.key for n in g_a.nodes.values() if n.kind != "target"}
    keys_b = {n.key for n in g_b.nodes.values() if n.kind != "target"}
    assert keys_a == keys_b
    assert keys_a  # non-empty: actually exercised some nodes


def test_endpoint_node_keys_are_root_relative_and_labeled(tmp_path):
    install_root, project_root = _seed_endpoint_fixture(tmp_path)
    # project skill so a `project/` key exists too
    project_skill = project_root / ".claude" / "skills" / "ui"
    project_skill.mkdir(parents=True)
    (project_skill / "SKILL.md").write_text("---\nname: ui\ndescription: d\n---\nrun\n")
    g = build_graph(install_root, mode="endpoint", project_root=project_root)

    project_skill_node = next(
        n for n in g.nodes.values() if n.kind == "skill" and "ui" in (n.key or "")
    )
    assert (project_skill_node.key or "").startswith("project/"), project_skill_node.key

    # the plugin (under install_root) and its bundled nodes are endpoint-labeled
    plugin_node = next(n for n in g.nodes.values() if n.kind == "plugin")
    assert (plugin_node.key or "").startswith("endpoint/"), plugin_node.key

    for n in g.nodes.values():
        if n.kind == "target":
            continue
        assert str(install_root) not in (n.key or ""), n.key
        assert str(project_root) not in (n.key or ""), n.key


def test_endpoint_direct_skill_and_project_skill_not_double_created(tmp_path):
    # An install-root direct skill AND a project skill with the same name must
    # produce two distinct skill nodes (different occurrences), not collapse or
    # trip the single-parent invariant.
    install_root = tmp_path / "claude"
    install_root.mkdir()
    direct_skill = install_root / "skills" / "deploy"
    direct_skill.mkdir(parents=True)
    (direct_skill / "SKILL.md").write_text("---\nname: deploy\ndescription: d\n---\nrun\n")
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    project_root = tmp_path / "project"
    project_skill = project_root / ".claude" / "skills" / "deploy"
    project_skill.mkdir(parents=True)
    (project_skill / "SKILL.md").write_text("---\nname: deploy\ndescription: d\n---\nrun\n")
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    skills = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skills) == 2
    assert all([n.kind for n in g.lineage(s)] == ["skill", "target"] for s in skills)


# --- Codex review fixes ---


def test_repo_plugin_inline_mcp_servers_in_plugin_json(tmp_path):
    """plugin.json with inline mcpServers must add mcp_server children of the plugin."""
    (tmp_path / ".claude-plugin").mkdir()
    plugin_json = {
        "name": "demo",
        "version": "1",
        "mcpServers": {"git": {"command": "npx", "args": ["@org/git-mcp@1.0.0"]}},
    }
    (tmp_path / ".claude-plugin" / "plugin.json").write_text(json.dumps(plugin_json))
    g = build_graph(tmp_path, mode="repo")
    plugin = next(n for n in g.nodes.values() if n.kind == "plugin")
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "plugin", "target"]
    assert g.lineage(mcp)[1].key == plugin.key


def test_repo_plugin_mcp_servers_string_path_does_not_duplicate_direct_mcp():
    """A root `.mcp.json` and a plugin.json `mcpServers` string that names the
    same file are two discovery paths for one MCP server. The graph keeps one
    occurrence."""
    root = Path(__file__).parent / "fixtures" / "repos" / "sample-plugin-string-mcp"
    g = build_graph(root, mode="repo")
    mcp_nodes = [n for n in g.nodes.values() if n.kind == "mcp_server"]
    assert len(mcp_nodes) == 1
    assert mcp_nodes[0].ref is not None
    assert mcp_nodes[0].ref.name == "@example/test-mcp"
    assert [n.kind for n in g.lineage(mcp_nodes[0])] == ["mcp_server", "plugin", "target"]


def test_endpoint_standalone_mcp_json_at_project_root(tmp_path):
    """<project>/.mcp.json must produce mcp_server children of the target in endpoint mode."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    project_root = tmp_path / "project"
    project_root.mkdir()
    (project_root / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"git": {"command": "npx", "args": ["@org/git-mcp@1.0.0"]}}})
    )
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "target"]


def test_endpoint_standalone_mcp_json_at_install_root(tmp_path):
    """<install_root>/.mcp.json must produce mcp_server children of the target in endpoint mode."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    (install_root / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["@mcp/fs@0.1.0"]}}})
    )
    project_root = tmp_path / "project"
    project_root.mkdir()
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    mcp = next(n for n in g.nodes.values() if n.kind == "mcp_server")
    assert [n.kind for n in g.lineage(mcp)] == ["mcp_server", "target"]


def test_repo_settings_json_enabled_plugins_are_plugin_nodes(tmp_path):
    """.claude/settings.json enabledPlugins in repo mode must produce plugin children of target."""
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"myplugin@marketplace": True}})
    )
    g = build_graph(tmp_path, mode="repo")
    plugins = [n for n in g.nodes.values() if n.kind == "plugin"]
    assert len(plugins) == 1
    assert [n.kind for n in g.lineage(plugins[0])] == ["plugin", "target"]


def test_repo_agent_frontmatter_mcp_is_child_of_agent_not_target(tmp_path):
    """Agent frontmatter mcpServers must become mcp_server children of the agent node,
    not agent-kind siblings under the target."""
    agents_dir = tmp_path / ".claude" / "agents"
    agents_dir.mkdir(parents=True)
    (agents_dir / "my-agent.md").write_text(
        "---\nmcpServers:\n  git:\n    command: npx\n"
        "    args: ['@org/git-mcp@1.0.0']\n---\n# Agent\n"
    )
    g = build_graph(tmp_path, mode="repo")
    g.validate()

    agent_nodes = [n for n in g.nodes.values() if n.kind == "agent"]
    assert len(agent_nodes) == 1
    mcp_nodes = [n for n in g.nodes.values() if n.kind == "mcp_server"]
    assert len(mcp_nodes) == 1

    children_of_agent = g.children_of(agent_nodes[0])
    assert any(n.kind == "mcp_server" for n in children_of_agent), (
        "mcp_server should be a child of the agent node, not the target"
    )
    assert [n.kind for n in g.lineage(mcp_nodes[0])] == ["mcp_server", "agent", "target"]


# --- Stage 4 Codex review fixes ---


def test_endpoint_direct_skill_packages_are_children_of_skill(tmp_path):
    """A direct endpoint skill's dep packages must have skill→target lineage,
    not be missing entirely (bug: _walk_skill_dir returned leaf refs only,
    no descend() into the skill dir)."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    skill_dir = install_root / "skills" / "deploy"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: deploy\ndescription: d\n---\nrun\n")
    (skill_dir / "package.json").write_text(
        '{"name":"deploy","version":"1","dependencies":{"lodash":"4.17.20"}}'
    )
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    g = build_graph(install_root, mode="endpoint")
    pkg = next((n for n in g.nodes.values() if n.kind == "package"), None)
    assert pkg is not None, "skill dep package must appear in the graph"
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "target"]
    assert g.scope_of(pkg) == "agent-dependency"


def test_endpoint_direct_agent_frontmatter_mcp_is_child_of_agent_not_target(tmp_path):
    """Agent frontmatter mcpServers in endpoint direct agents must become
    mcp_server children of the agent node, not siblings under the target
    (bug: enumerate_dir returned flat refs; all were attached to target)."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    agents_dir = install_root / "agents"
    agents_dir.mkdir(parents=True)
    (agents_dir / "my-agent.md").write_text(
        "---\nmcpServers:\n  git:\n    command: npx\n"
        "    args: ['@org/git-mcp@1.0.0']\n---\n# Agent\n"
    )
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    g = build_graph(install_root, mode="endpoint")
    g.validate()
    agent_nodes = [n for n in g.nodes.values() if n.kind == "agent"]
    assert len(agent_nodes) == 1
    mcp_nodes = [n for n in g.nodes.values() if n.kind == "mcp_server"]
    assert len(mcp_nodes) == 1
    assert [n.kind for n in g.lineage(mcp_nodes[0])] == ["mcp_server", "agent", "target"]
    children_of_agent = g.children_of(agent_nodes[0])
    assert any(n.kind == "mcp_server" for n in children_of_agent)


@pytest.mark.parametrize(
    "frontmatter",
    ["mcpServers: invalid", "hooks: invalid", "field: ]"],
)
def test_endpoint_direct_agent_malformed_frontmatter_is_reported(tmp_path, frontmatter):
    install_root = tmp_path / "claude"
    agents_dir = install_root / "agents"
    agents_dir.mkdir(parents=True)
    (agents_dir / "agent.md").write_text(f"---\n{frontmatter}\n---\n# Agent\n")
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", warnings=warnings)

    assert any("agent definition" in warning for warning in warnings), warnings


# --- Stage 4 second Codex review fixes ---


def test_endpoint_plugin_warnings_propagated_from_build_graph(tmp_path):
    """_load_plugins_map warnings (e.g. malformed installed_plugins.json) must
    surface via the warnings= accumulator passed to build_graph, not be
    silently dropped by the graph builder."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    plugins_dir = install_root / "plugins"
    plugins_dir.mkdir()
    (plugins_dir / "installed_plugins.json").write_text("this is not valid json{{{{")

    warnings: list[str] = []
    g = build_graph(install_root, mode="endpoint", warnings=warnings)
    g.validate()
    assert any("installed_plugins.json" in w for w in warnings), (
        f"expected a warning about malformed installed_plugins.json, got: {warnings}"
    )


def test_endpoint_malformed_lockfile_lowers_coverage(tmp_path):
    """A malformed installed_plugins.json drops the ENTIRE plugin map, so the
    warning `_load_plugins_map` records must survive as a coverage gap
    (`graph.warnings.gaps`) all the way through `_seed_endpoint`'s merge —
    not just as a plain note in `warnings`, which `_component_gap_count`
    ignores and would let the BOM report `composition_coverage=complete`
    despite dropping every installed plugin."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    plugins_dir = install_root / "plugins"
    plugins_dir.mkdir()
    (plugins_dir / "installed_plugins.json").write_text("this is not valid json{{{{")

    g = build_graph(install_root, mode="endpoint")
    assert any("installed_plugins.json" in gap for gap in g.warnings.gaps), (
        f"expected the malformed lockfile to be recorded as a coverage gap, got: {g.warnings.gaps}"
    )


def test_endpoint_enabled_plugins_require_an_install_lockfile(tmp_path):
    (tmp_path / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"plugin@marketplace": True}})
    )

    warnings: list[str] = []
    build_graph(tmp_path, mode="endpoint", warnings=warnings)

    assert any("installed_plugins.json" in warning for warning in warnings), warnings


@pytest.mark.parametrize(
    "source",
    [
        {"source": "git", "url": " "},
        {"source": "git"},
        "not-an-object",
    ],
)
def test_endpoint_invalid_marketplace_source_is_reported(tmp_path, source):
    install_path = tmp_path / "cache" / "plugin" / "1.0"
    install_path.mkdir(parents=True)
    (tmp_path / "settings.json").write_text(
        json.dumps(
            {
                "enabledPlugins": {"plugin@internal": True},
                "extraKnownMarketplaces": {"internal": {"source": source}},
            }
        )
    )
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "plugin@internal": [
                        {"scope": "user", "version": "1.0", "installPath": str(install_path)}
                    ]
                }
            }
        )
    )

    warnings: list[str] = []
    build_graph(tmp_path, mode="endpoint", warnings=warnings)

    assert any("marketplace source" in warning for warning in warnings), warnings


def test_endpoint_malformed_settings_hooks_are_reported(tmp_path):
    (tmp_path / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": "not-an-array"}}))

    warnings: list[str] = []
    build_graph(tmp_path, mode="endpoint", warnings=warnings)

    assert any("settings hook" in warning for warning in warnings), warnings


@pytest.mark.parametrize(
    "enabled_plugins",
    [[], "plugin@marketplace", {"plugin@marketplace": 1}, {"plugin": True}],
)
def test_endpoint_malformed_enabled_plugins_are_reported(tmp_path, enabled_plugins):
    (tmp_path / "settings.json").write_text(json.dumps({"enabledPlugins": enabled_plugins}))

    warnings: list[str] = []
    build_graph(tmp_path, mode="endpoint", warnings=warnings)

    assert any("enabledPlugins" in warning for warning in warnings), warnings


def test_endpoint_partially_malformed_plugin_install_entries_are_reported(tmp_path):
    install_path = tmp_path / "cache" / "plugin" / "1.0"
    install_path.mkdir(parents=True)
    (tmp_path / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"plugin@marketplace": True}})
    )
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "plugin@marketplace": [
                        "malformed-entry",
                        {"scope": "user", "version": "1.0", "installPath": str(install_path)},
                    ]
                }
            }
        )
    )

    warnings: list[str] = []
    build_graph(tmp_path, mode="endpoint", warnings=warnings)

    assert any("invalid install entry" in warning for warning in warnings), warnings


def test_endpoint_plugin_missing_manifest_is_reported(tmp_path):
    install_root = tmp_path / "claude"
    install_path = install_root / "cache" / "plugin" / "1.0"
    install_path.mkdir(parents=True)
    (install_root / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"plugin@marketplace": True}})
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "plugin@marketplace": [
                        {"scope": "user", "version": "1.0", "installPath": str(install_path)}
                    ]
                }
            }
        )
    )

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", warnings=warnings)

    assert any("plugin.json" in warning for warning in warnings), warnings


@pytest.mark.parametrize(
    ("filename", "contents"),
    [
        ("package-lock.json", '{"lockfileVersion": 3, "packages": []}'),
        ("package-lock.json", '{"lockfileVersion": 1, "dependencies": {}}'),
        ("bun.lock", '{"packages": []}'),
        ("uv.lock", "version = 1\npackage = {}"),
        ("package.json", '{"dependencies": []}'),
        ("pyproject.toml", "[project]\ndependencies = {}"),
    ],
)
def test_endpoint_plugin_dependency_parse_failures_are_reported(tmp_path, filename, contents):
    install_root = tmp_path / "claude"
    install_path = install_root / "cache" / "plugin" / "1.0"
    install_path.mkdir(parents=True)
    (install_root / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"plugin@marketplace": True}})
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "plugin@marketplace": [
                        {"scope": "user", "version": "1.0", "installPath": str(install_path)}
                    ]
                }
            }
        )
    )
    (install_path / filename).write_text(contents)

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", warnings=warnings)

    assert any(filename in warning for warning in warnings), warnings


def test_endpoint_standalone_mcp_shape_failures_are_reported(tmp_path):
    (tmp_path / "settings.json").write_text("{}")
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "installed_plugins.json").write_text('{"plugins": {}}')
    (tmp_path / ".mcp.json").write_text('{"mcpServers": []}')

    warnings: list[str] = []
    build_graph(tmp_path, mode="endpoint", warnings=warnings)

    assert any(".mcp.json" in warning for warning in warnings), warnings


@pytest.mark.parametrize(
    ("relative_path", "contents"),
    [
        (".mcp.json", '{"mcpServers": []}'),
        ("hooks/hooks.json", '{"hooks": []}'),
    ],
)
def test_endpoint_plugin_surface_parse_failures_are_reported(tmp_path, relative_path, contents):
    install_root = tmp_path / "claude"
    install_path = install_root / "cache" / "plugin" / "1.0"
    (install_path / ".claude-plugin").mkdir(parents=True)
    (install_path / ".claude-plugin" / "plugin.json").write_text('{"name": "plugin"}')
    (install_root / "settings.json").parent.mkdir(parents=True, exist_ok=True)
    (install_root / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"plugin@marketplace": True}})
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "plugin@marketplace": [
                        {"scope": "user", "version": "1.0", "installPath": str(install_path)}
                    ]
                }
            }
        )
    )
    malformed = install_path / relative_path
    malformed.parent.mkdir(parents=True, exist_ok=True)
    malformed.write_text(contents)

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", warnings=warnings)

    assert any(relative_path in warning for warning in warnings), warnings


@pytest.mark.parametrize("field", ["mcpServers", "hooks"])
def test_endpoint_plugin_inline_surface_shape_failures_are_reported(tmp_path, field):
    install_root = tmp_path / "claude"
    install_path = install_root / "cache" / "plugin" / "1.0"
    (install_path / ".claude-plugin").mkdir(parents=True)
    (install_path / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": "plugin", field: []})
    )
    (install_root / "settings.json").parent.mkdir(parents=True, exist_ok=True)
    (install_root / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"plugin@marketplace": True}})
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "plugin@marketplace": [
                        {"scope": "user", "version": "1.0", "installPath": str(install_path)}
                    ]
                }
            }
        )
    )

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", warnings=warnings)

    assert any("plugin.json" in warning for warning in warnings), warnings


def test_endpoint_plugin_missing_referenced_mcp_is_reported(tmp_path):
    install_root = tmp_path / "claude"
    install_path = install_root / "cache" / "plugin" / "1.0"
    (install_path / ".claude-plugin").mkdir(parents=True)
    (install_path / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": "plugin", "mcpServers": "missing-mcp.json"})
    )
    (install_root / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"plugin@marketplace": True}})
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "plugin@marketplace": [
                        {"scope": "user", "version": "1.0", "installPath": str(install_path)}
                    ]
                }
            }
        )
    )

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", warnings=warnings)

    assert any("missing-mcp.json" in warning for warning in warnings), warnings


@pytest.mark.parametrize(
    ("plugin_data", "expected_warning"),
    [
        ({"name": "plugin", "hooks": "missing-hooks.json"}, "missing-hooks.json"),
        ({"name": "plugin", "hooks": {"PreToolUse": "not-an-array"}}, "plugin hook"),
        ({"name": "plugin", "dependencies": {"helper": "1"}}, "dependencies"),
        ({"name": "plugin", "skills": "missing-skills"}, "skills"),
        ({"name": "plugin", "commands": "missing-commands"}, "commands"),
        ({"name": "plugin", "agents": "missing-agents"}, "agents"),
        ({"name": "plugin", "skills": []}, "skills"),
    ],
)
def test_endpoint_plugin_malformed_declared_surface_is_reported(
    tmp_path, plugin_data, expected_warning
):
    install_root = tmp_path / "claude"
    install_path = install_root / "cache" / "plugin" / "1.0"
    (install_path / ".claude-plugin").mkdir(parents=True)
    (install_path / ".claude-plugin" / "plugin.json").write_text(json.dumps(plugin_data))
    (install_root / "settings.json").write_text(
        json.dumps({"enabledPlugins": {"plugin@marketplace": True}})
    )
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "plugin@marketplace": [
                        {"scope": "user", "version": "1.0", "installPath": str(install_path)}
                    ]
                }
            }
        )
    )

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", warnings=warnings)

    assert any(expected_warning in warning for warning in warnings), warnings


def test_endpoint_direct_skill_source_provenance_stamped(tmp_path):
    """Direct endpoint skills whose SKILL.md appears in a .skill-lock.json
    must carry source_provenance in their ref's extra dict (parity with the
    old _parse_direct_skill path in claude_install)."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    skill_dir = install_root / "skills" / "aws-api"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: aws-api\ndescription: d\n---\nrun\n")
    # .skill-lock.json at install_root (candidate: skills_root.parent/.skill-lock.json)
    (install_root / ".skill-lock.json").write_text(
        json.dumps(
            {
                "skills": {
                    "aws-api": {
                        "source": "https://github.com/user/aws-api-skill",
                        "sourceType": "github",
                        "ref": "abc123",
                    }
                }
            }
        )
    )
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )

    g = build_graph(install_root, mode="endpoint")
    skill_nodes = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skill_nodes) == 1
    assert skill_nodes[0].ref is not None
    provenance = skill_nodes[0].ref.extra.get("source_provenance")
    assert isinstance(provenance, dict), "source_provenance must be a dict stamped on the skill ref"
    assert provenance.get("status") == "known"
    assert provenance.get("source") == "https://github.com/user/aws-api-skill"
    assert provenance.get("ref") == "abc123"


# --- Stage 5 Codex review fixes ---


def test_endpoint_project_skill_symlink_followed(tmp_path):
    """Project skills at <project>/.claude/skills/<name> that are symlinks to
    another directory must be discovered in endpoint mode.

    Old path: _walk_project_skill_dirs called _walk_skill_dir (Path.iterdir,
    follows symlinks) before the iter_unignored_files walk. New path: must also
    call _add_skills_from_dir (iterdir-based) so symlinked skill dirs are found.
    """
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    project_root = tmp_path / "project"
    project_root.mkdir()

    real_skill_dir = tmp_path / "skills-store" / "aws-api"
    real_skill_dir.mkdir(parents=True)
    (real_skill_dir / "SKILL.md").write_text("---\nname: aws-api\ndescription: d\n---\nrun\n")
    (real_skill_dir / "package.json").write_text(
        '{"name":"aws-api","version":"1","dependencies":{"boto3":"1.34.0"}}'
    )

    skills_dir = project_root / ".claude" / "skills"
    skills_dir.mkdir(parents=True)
    os.symlink(real_skill_dir, skills_dir / "aws-api")

    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    skill_nodes = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skill_nodes) == 1, (
        f"Expected 1 skill node for symlinked skill dir, got {len(skill_nodes)}"
    )
    assert [n.kind for n in g.lineage(skill_nodes[0])] == ["skill", "target"]
    pkg_nodes = [n for n in g.nodes.values() if n.kind == "package"]
    assert len(pkg_nodes) == 1, (
        "package.json inside symlinked skill dir must produce a package node"
    )


def test_endpoint_direct_skill_symlink_followed(tmp_path):
    """Install-root skills at <install-root>/skills/<name> that are symlinks to
    another directory must be discovered in endpoint mode.

    `_add_direct_endpoint_skills` walks `skills_dir` via
    `_iter_skill_subdirs_following_symlinks`, which follows symlinked
    directory entries (unlike `Path.rglob`/`Path.walk`, which default to
    `follow_symlinks=False` and exclude a symlinked entry from the walk
    entirely -- verified against CPython's own os.walk/pathlib source). A
    symlinked skill directly under `skills/` must be discovered.
    """
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )

    real_skill_dir = tmp_path / "skills-store" / "aws-api"
    real_skill_dir.mkdir(parents=True)
    (real_skill_dir / "SKILL.md").write_text("---\nname: aws-api\ndescription: d\n---\nrun\n")
    (real_skill_dir / "package.json").write_text(
        '{"name":"aws-api","version":"1","dependencies":{"boto3":"1.34.0"}}'
    )

    skills_dir = install_root / "skills"
    skills_dir.mkdir()
    os.symlink(real_skill_dir, skills_dir / "aws-api")

    g = build_graph(install_root, mode="endpoint")
    skill_nodes = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skill_nodes) == 1, (
        f"Expected 1 skill node for symlinked install-root skill dir, got {len(skill_nodes)}"
    )
    pkg_nodes = [n for n in g.nodes.values() if n.kind == "package"]
    assert len(pkg_nodes) == 1, (
        "package.json inside symlinked skill dir must produce a package node"
    )


def test_endpoint_nested_skill_symlink_followed(tmp_path):
    """A symlink nested below the top level of `skills/` (a real directory
    containing a symlinked skill) must also be discovered.

    `Path.rglob`/`Path.walk()` exclude a symlinked directory entry from
    traversal at every depth, not just the first — the direct-child case is
    the same underlying `follow_symlinks=False` default fixed for
    `test_endpoint_direct_skill_symlink_followed`, so a symlink one level
    deeper (`skills/team/aws-api -> ...`) hits it identically.
    """
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )

    real_skill_dir = tmp_path / "skills-store" / "aws-api"
    real_skill_dir.mkdir(parents=True)
    (real_skill_dir / "SKILL.md").write_text("---\nname: aws-api\ndescription: d\n---\nrun\n")
    (real_skill_dir / "package.json").write_text(
        '{"name":"aws-api","version":"1","dependencies":{"boto3":"1.34.0"}}'
    )

    team_dir = install_root / "skills" / "team"
    team_dir.mkdir(parents=True)
    os.symlink(real_skill_dir, team_dir / "aws-api")

    g = build_graph(install_root, mode="endpoint")
    skill_nodes = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skill_nodes) == 1, (
        f"Expected 1 skill node for nested symlinked install-root skill dir, got {len(skill_nodes)}"
    )
    pkg_nodes = [n for n in g.nodes.values() if n.kind == "package"]
    assert len(pkg_nodes) == 1, (
        "package.json inside nested symlinked skill dir must produce a package node"
    )


def test_endpoint_skill_symlink_cycle_does_not_hang(tmp_path):
    """A symlink cycle under `skills/` must terminate the walk, not loop
    forever, while still discovering a real skill reached before the cycle."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )

    skills_dir = install_root / "skills"
    real_skill_dir = skills_dir / "aws-api"
    real_skill_dir.mkdir(parents=True)
    (real_skill_dir / "SKILL.md").write_text("---\nname: aws-api\ndescription: d\n---\nrun\n")
    os.symlink(skills_dir, real_skill_dir / "loop")

    g = build_graph(install_root, mode="endpoint")
    skill_nodes = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skill_nodes) == 1, (
        f"Expected 1 skill node with a symlink cycle present, got {len(skill_nodes)}"
    )


def test_endpoint_unreadable_skill_subdir_is_a_coverage_gap(tmp_path):
    """A skill subdirectory the walk has already identified but cannot list
    (permission denied) must lower composition coverage, not vanish silently.

    `_iter_skill_subdirs_following_symlinks`'s `iterdir()` try/except used to
    swallow the `PermissionError` with a bare `continue`; a scan of a real
    endpoint hitting a locked-down directory would then report
    `composition_coverage=complete` despite an unread subtree.
    """
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )

    skills_dir = install_root / "skills"
    locked_dir = skills_dir / "locked"
    locked_dir.mkdir(parents=True)
    (locked_dir / "SKILL.md").write_text("---\nname: locked\ndescription: d\n---\nrun\n")
    os.chmod(locked_dir, 0o000)
    try:
        warnings: list[str] = []
        g = build_graph(install_root, mode="endpoint", warnings=warnings)
    finally:
        os.chmod(locked_dir, 0o755)

    if os.getuid() != 0:
        assert any("could not list" in w and "locked" in w for w in warnings)
        assert not any(n.kind == "skill" for n in g.nodes.values())


def test_repo_bundled_plugin_dep_refs_are_component_nodes(tmp_path):
    """plugin.json 'dependencies' refs pass through _with_plugin_context (which
    stamps component_type='component') before the kind-guard, so they end up as
    'component' kind nodes — not silently dropped.

    Codex review claimed these are skipped; this test proves they are not.
    """
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text(
        '{"name":"demo","version":"1","dependencies":["helper-lib"]}'
    )
    g = build_graph(tmp_path, mode="repo")
    component_nodes = [n for n in g.nodes.values() if n.kind == "component"]
    assert len(component_nodes) == 1, (
        f"Expected 1 'component' node for plugin-dep/helper-lib, got {len(component_nodes)}"
    )
    assert component_nodes[0].ref is not None
    assert component_nodes[0].ref.name == "helper-lib"
    assert component_nodes[0].ref.component_identity is None
    assert [n.kind for n in g.lineage(component_nodes[0])] == ["component", "plugin", "target"]


def test_repo_gitignored_root_dep_manifest_skipped(tmp_path):
    """A dep manifest at the repo root that is gitignored must not surface
    packages in the graph (parity with parse_repo_grouped which uses
    iter_unignored_files).
    """
    (tmp_path / ".gitignore").write_text("package.json\n")
    (tmp_path / "package.json").write_text(
        '{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}'
    )
    g = build_graph(tmp_path, mode="repo")
    pkg_nodes = [n for n in g.nodes.values() if n.kind == "package"]
    assert len(pkg_nodes) == 0, (
        "gitignored package.json at repo root must not surface package nodes"
    )


def test_repo_root_gitignore_skips_nested_skill_dep_manifest(tmp_path):
    """A nested skill's dep manifest ignored by the SCAN-ROOT .gitignore must not
    surface a package node, while the skill (tracked component) still does.

    Reproduces the Codex P2: descent into the nested skill dir previously loaded
    the SKILL dir's own (absent) .gitignore and evaluated a dir-relative path, so
    a scan-root ignore rule for `.claude/skills/deploy/package.json` was never
    honored. parse_repo_grouped loads the root spec once and evaluates
    root-relative, so it would skip the manifest.
    """
    _skill_with_dep(tmp_path, ".claude/skills/deploy")
    (tmp_path / ".gitignore").write_text(".claude/skills/deploy/package.json\n")

    g = build_graph(tmp_path, mode="repo")
    pkg_nodes = [n for n in g.nodes.values() if n.kind == "package"]
    assert len(pkg_nodes) == 0, "scan-root gitignore must skip the nested skill's package.json"
    # the skill itself (tracked component manifest) is still discovered
    assert len([n for n in g.nodes.values() if n.kind == "skill"]) == 1

    # include_gitignored=True bypasses all ignore filtering: the dep reappears
    g2 = build_graph(tmp_path, mode="repo", include_gitignored=True)
    pkg_nodes2 = [n for n in g2.nodes.values() if n.kind == "package"]
    assert len(pkg_nodes2) == 1
    assert [n.kind for n in g2.lineage(pkg_nodes2[0])] == ["package", "skill", "target"]


def test_repo_root_gitignore_skips_nested_plugin_dep_manifest(tmp_path):
    """A nested plugin's own dep manifest ignored by the SCAN-ROOT .gitignore
    must not surface a package node, while the plugin (tracked) still does."""
    base = tmp_path / "packages" / "plugin"
    (base / ".claude-plugin").mkdir(parents=True)
    (base / ".claude-plugin" / "plugin.json").write_text('{"name":"demo","version":"1"}')
    (base / "package.json").write_text(
        '{"name":"demo","version":"1","dependencies":{"left-pad":"1.0.0"}}'
    )
    (tmp_path / ".gitignore").write_text("packages/plugin/package.json\n")

    g = build_graph(tmp_path, mode="repo")
    assert len([n for n in g.nodes.values() if n.kind == "package"]) == 0, (
        "scan-root gitignore must skip the nested plugin's package.json"
    )
    assert len([n for n in g.nodes.values() if n.kind == "plugin"]) == 1

    g2 = build_graph(tmp_path, mode="repo", include_gitignored=True)
    pkg_nodes2 = [n for n in g2.nodes.values() if n.kind == "package"]
    assert len(pkg_nodes2) == 1
    assert [n.kind for n in g2.lineage(pkg_nodes2[0])] == ["package", "plugin", "target"]


def test_repo_non_ignored_nested_dep_still_discovered(tmp_path):
    """No over-filtering: a scan-root .gitignore that ignores something else must
    NOT suppress a nested skill's dep manifest."""
    _skill_with_dep(tmp_path, ".claude/skills/deploy")
    (tmp_path / ".gitignore").write_text("dist/\nnode_modules/\n")
    g = build_graph(tmp_path, mode="repo")
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert [n.kind for n in g.lineage(pkg)] == ["package", "skill", "target"]


def test_plugin_skill_symlink_escape_rejected(tmp_path):
    """A plugin's skills/ entry that symlinks outside the plugin root must be
    rejected, mirroring the escape check in claude_plugin_root._parse_bundled_skills
    (subdir_resolved.is_relative_to(plugin_root_resolved))."""
    plugin_root = tmp_path / "plugin"
    (plugin_root / ".claude-plugin").mkdir(parents=True)
    (plugin_root / ".claude-plugin" / "plugin.json").write_text(
        '{"name": "demo", "version": "1.0.0"}'
    )
    (plugin_root / "skills").mkdir()

    outside_skill = tmp_path / "outside-skills" / "bad-skill"
    outside_skill.mkdir(parents=True)
    (outside_skill / "SKILL.md").write_text("---\nname: bad-skill\ndescription: d\n---\nrun\n")

    os.symlink(outside_skill, plugin_root / "skills" / "bad-skill")

    g = build_graph(tmp_path, mode="repo")
    skill_nodes = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skill_nodes) == 0, (
        "plugin skill entry symlinking outside the plugin root must be rejected"
    )
    assert len([n for n in g.nodes.values() if n.kind == "plugin"]) == 1


def test_plugin_skill_inside_plugin_root_accepted(tmp_path):
    """A plugin's skills/ entry that is a legitimate symlink within the plugin
    root (e.g. a relative symlink) is accepted — the bounds check is not too strict."""
    plugin_root = tmp_path / "plugin"
    (plugin_root / ".claude-plugin").mkdir(parents=True)
    (plugin_root / ".claude-plugin" / "plugin.json").write_text(
        '{"name": "demo", "version": "1.0.0"}'
    )
    real_skill = plugin_root / "bundled-skills" / "good-skill"
    real_skill.mkdir(parents=True)
    (real_skill / "SKILL.md").write_text("---\nname: good-skill\ndescription: d\n---\nrun\n")
    skills_dir = plugin_root / "skills"
    skills_dir.mkdir()
    os.symlink(real_skill, skills_dir / "good-skill")

    g = build_graph(tmp_path, mode="repo")
    skill_nodes = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skill_nodes) == 1, "plugin skill symlink within the plugin root must be accepted"


def _bundled_skill(plugin_root, rel, *, skill_name, dep_name):
    d = plugin_root / rel
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(f"---\nname: {skill_name}\ndescription: d\n---\nrun\n")
    (d / "package.json").write_text(
        f'{{"name":"{skill_name}","version":"1","dependencies":{{"{dep_name}":"1.0.0"}}}}'
    )
    return d


def test_repo_bundled_skill_under_gitignored_path_excluded_by_default(tmp_path):
    """A plugin's bundled skill at a scan-root-gitignored path must NOT produce a
    skill node by default; a non-ignored sibling skill is still fully discovered
    (skill + its dep). With include_gitignored=True the ignored one appears too."""
    (tmp_path / ".gitignore").write_text("skills/private/\n")
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name":"demo","version":"1"}')
    _bundled_skill(tmp_path, "skills/public", skill_name="public-skill", dep_name="lodash")
    _bundled_skill(tmp_path, "skills/private", skill_name="private-skill", dep_name="left-pad")

    g = build_graph(tmp_path, mode="repo")
    skill_keys = [n.key for n in g.nodes.values() if n.kind == "skill"]
    assert len(skill_keys) == 1, "gitignored bundled skill must be excluded by default"
    pkg_keys = [n.key or "" for n in g.nodes.values() if n.kind == "package"]
    assert any("lodash" in k for k in pkg_keys), "non-ignored skill's dep must still be discovered"
    assert not any("left-pad" in k for k in pkg_keys), "gitignored skill's dep must not be reached"

    g_all = build_graph(tmp_path, mode="repo", include_gitignored=True)
    skill_keys_all = [n.key for n in g_all.nodes.values() if n.kind == "skill"]
    assert len(skill_keys_all) == 2, "include_gitignored=True must include the ignored skill"
    pkg_keys_all = [n.key or "" for n in g_all.nodes.values() if n.kind == "package"]
    assert any("left-pad" in k for k in pkg_keys_all), (
        "include_gitignored=True must reach the ignored skill's dep"
    )


def test_endpoint_enabled_plugin_missing_from_map_emits_warning(tmp_path):
    """An enabled plugin key absent from installed_plugins.json must append the
    parse_install-parity warning to the build_graph warnings channel."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    settings = {"enabledPlugins": {"ghost@mp": True}}
    (install_root / "settings.json").write_text(json.dumps(settings))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    project_root = tmp_path / "project"
    project_root.mkdir()

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", project_root=project_root, warnings=warnings)
    assert "plugin ghost@mp enabled but missing from installed_plugins.json" in warnings


def test_endpoint_ambiguous_install_entries_emit_scope_warning(tmp_path):
    """When installed_plugins.json has multiple valid entries and none matches
    the enabling scope, _select_install_entry returns a fallback warning that
    build_graph must surface (parity with parse_install)."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    install_path = install_root / "cache" / "demo" / "1.0.0"
    install_path.mkdir(parents=True)
    _skill_with_dep(install_path, "skills/deploy")
    # Enabled at user scope (settings.json is the user layer); both install
    # entries carry non-user scopes, so neither matches → fallback warning.
    (install_root / "settings.json").write_text(json.dumps({"enabledPlugins": {"demo@mp": True}}))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "version": 1,
                "plugins": {
                    "demo@mp": [
                        {"scope": "project", "version": "1.0.0", "installPath": str(install_path)},
                        {"scope": "local", "version": "2.0.0", "installPath": str(install_path)},
                    ]
                },
            }
        )
    )
    project_root = tmp_path / "project"
    project_root.mkdir()

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", project_root=project_root, warnings=warnings)
    assert any("no scope match" in w for w in warnings), warnings


def test_repo_bundled_plugin_mcp_under_gitignore_excluded_by_default(tmp_path):
    """A plugin's bundled `.mcp.json` that the scan-root `.gitignore` excludes
    must not be emitted by default (parity with parse_repo_grouped's secondary-ref
    filtering); `--include-gitignored` restores it."""
    (tmp_path / ".gitignore").write_text(".mcp.json\n")
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name":"demo","version":"1"}')
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"git":{"command":"npx","args":["@scope/git-mcp@1.2.3"]}}}'
    )
    g_default = build_graph(tmp_path, mode="repo")
    assert not [n for n in g_default.nodes.values() if n.kind == "mcp_server"]

    g_all = build_graph(tmp_path, mode="repo", include_gitignored=True)
    assert [n for n in g_all.nodes.values() if n.kind == "mcp_server"]


def test_endpoint_installed_plugin_gitignore_does_not_filter_bundled_mcp(tmp_path):
    """An active installed plugin whose install dir has a `.gitignore` ignoring
    `.mcp.json` must STILL emit its bundled MCP in endpoint mode. Installed
    plugins are artifacts, not repo source — the old `walk_plugin_root` path never
    filtered them by a `.gitignore`. Regression guard for the per-directory
    `_ignore_context` fallback that loaded the installed plugin's own `.gitignore`."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    install_path = install_root / "cache" / "demo" / "1.0.0"
    install_path.mkdir(parents=True)
    (install_path / ".gitignore").write_text(".mcp.json\n")
    (install_path / ".claude-plugin").mkdir()
    (install_path / ".claude-plugin" / "plugin.json").write_text(
        '{"name":"demo","version":"1.0.0"}'
    )
    (install_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"git": {"command": "npx", "args": ["@scope/git-mcp@1.2.3"]}}})
    )
    (install_root / "settings.json").write_text(json.dumps({"enabledPlugins": {"demo@mp": True}}))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "version": 1,
                "plugins": {
                    "demo@mp": [
                        {"scope": "user", "version": "1.0.0", "installPath": str(install_path)}
                    ]
                },
            }
        )
    )
    project_root = tmp_path / "project"
    project_root.mkdir()
    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    mcp_nodes = [n for n in g.nodes.values() if n.kind == "mcp_server"]
    assert mcp_nodes, "endpoint must not gitignore-filter an installed plugin's bundled MCP"
    assert [n.kind for n in g.lineage(mcp_nodes[0])] == ["mcp_server", "plugin", "target"]


def test_endpoint_non_string_version_entry_emits_warning(tmp_path):
    """A plugin install entry with a non-string `version` is skipped; build_graph
    must surface the parse_install-parity warning rather than dropping the plugin
    (and all its components) silently."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    install_path = install_root / "cache" / "demo" / "1.0.0"
    install_path.mkdir(parents=True)
    _skill_with_dep(install_path, "skills/deploy")
    (install_root / "settings.json").write_text(json.dumps({"enabledPlugins": {"demo@mp": True}}))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "version": 1,
                "plugins": {
                    "demo@mp": [{"scope": "user", "version": 123, "installPath": str(install_path)}]
                },
            }
        )
    )
    project_root = tmp_path / "project"
    project_root.mkdir()

    warnings: list[str] = []
    build_graph(install_root, mode="endpoint", project_root=project_root, warnings=warnings)
    assert any("non-string version" in w for w in warnings), warnings


def test_endpoint_enabled_plugin_missing_from_map_lowers_coverage(tmp_path):
    """The whole plugin failed to compose — no node, no contents — so the
    'missing from installed_plugins.json' warning must be a coverage gap
    (`graph.warnings.gaps`), which is what `tools.scan._component_gap_count`
    reads. A plain warning would let a BOM with a silently dropped plugin
    report `complete`."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    settings = {"enabledPlugins": {"ghost@mp": True}}
    (install_root / "settings.json").write_text(json.dumps(settings))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    project_root = tmp_path / "project"
    project_root.mkdir()

    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    assert any(
        "ghost@mp enabled but missing from installed_plugins.json" in gap for gap in g.warnings.gaps
    )


def test_endpoint_non_string_version_entry_lowers_coverage(tmp_path):
    """Same rationale as the sibling test above: a non-string version drops
    the whole plugin, so it must count as a coverage gap."""
    install_root = tmp_path / "claude"
    install_root.mkdir()
    install_path = install_root / "cache" / "demo" / "1.0.0"
    install_path.mkdir(parents=True)
    _skill_with_dep(install_path, "skills/deploy")
    (install_root / "settings.json").write_text(json.dumps({"enabledPlugins": {"demo@mp": True}}))
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps(
            {
                "version": 1,
                "plugins": {
                    "demo@mp": [{"scope": "user", "version": 123, "installPath": str(install_path)}]
                },
            }
        )
    )
    project_root = tmp_path / "project"
    project_root.mkdir()

    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    assert any("non-string version" in gap for gap in g.warnings.gaps)


def test_repo_malformed_plugin_dependency_entry_lowers_coverage(tmp_path):
    """A `dependencies[]` entry that is neither a string nor a `{name, version}`
    object is dropped rather than emitted; that must count as a coverage gap
    (Codex review, PR #179: `claude_plugin_root._parse_manifest_refs` recorded
    this as a plain note, not a gap, so a BOM with a silently dropped
    dependency reported `complete`)."""
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": "demo", "version": "1", "dependencies": [123]})
    )
    g = build_graph(tmp_path, mode="repo")
    assert any(
        "must be a dependency string or object with a string name" in gap for gap in g.warnings.gaps
    )


def test_repo_plugin_mcp_servers_referenced_file_missing_lowers_coverage(tmp_path):
    """`mcpServers` naming a file that does not exist drops every server it
    would have declared; that must count as a coverage gap, same rationale as
    the malformed-dependency case above."""
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": "demo", "version": "1", "mcpServers": "./missing.json"})
    )
    g = build_graph(tmp_path, mode="repo")
    assert any("referenced MCP manifest is unavailable" in gap for gap in g.warnings.gaps)


# --- Codex PR #131 review fixes ---


def test_endpoint_project_skill_source_provenance_stamped(tmp_path):
    """Project skills under <project>/.claude/skills must carry source_provenance
    when a skills-lock records their install source (parity with the old
    _walk_project_skill_dirs -> _parse_direct_skill path). Finding 1: the graph
    project-skill walk skipped this stamping; only direct endpoint skills had it.
    """
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    project_root = tmp_path / "project"
    skill_dir = project_root / ".claude" / "skills" / "aws-api"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: aws-api\ndescription: d\n---\nrun\n")
    # skills-lock candidate: <project>/.claude/skills/../.skill-lock.json
    (project_root / ".claude" / "skills" / ".skill-lock.json").write_text(
        json.dumps(
            {
                "skills": {
                    "aws-api": {
                        "source": "https://github.com/user/aws-api-skill",
                        "sourceType": "github",
                        "ref": "abc123",
                    }
                }
            }
        )
    )

    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    skill_nodes = [n for n in g.nodes.values() if n.kind == "skill"]
    assert len(skill_nodes) == 1
    assert skill_nodes[0].ref is not None
    provenance = skill_nodes[0].ref.extra.get("source_provenance")
    assert isinstance(provenance, dict), "project skill ref must carry source_provenance"
    assert provenance.get("source") == "https://github.com/user/aws-api-skill"
    assert provenance.get("ref") == "abc123"


def test_repo_dot_claude_skill_has_no_source_provenance(tmp_path):
    """Repo-mode .claude/skills must NOT stamp provenance: the old REGISTRY path
    called claude_skill.parse directly (no _parse_direct_skill), so repo skills
    never carried source_provenance even with a skills-lock present. Provenance
    stamping is scoped to the endpoint project-skill walk only."""
    skill_dir = tmp_path / ".claude" / "skills" / "aws-api"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: aws-api\ndescription: d\n---\nrun\n")
    (tmp_path / ".claude" / "skills" / ".skill-lock.json").write_text(
        json.dumps({"skills": {"aws-api": {"source": "https://example/x", "ref": "abc"}}})
    )
    g = build_graph(tmp_path, mode="repo")
    skill = next(n for n in g.nodes.values() if n.kind == "skill")
    assert skill.ref is not None
    assert skill.ref.extra.get("source_provenance") is None


def test_repo_manifest_and_lockfile_same_dir_emits_one_node_per_dep(tmp_path):
    """[correct-new-behavior] A dir with BOTH package.json and package-lock.json
    must emit the dependency ONCE (lockfile-preferred, ADR-0008), not twice.

    Before the fix _add_dep_manifest_packages iterated every present manifest, so
    a direct dep declared in package.json AND pinned in package-lock.json yielded
    two package nodes (occurrence keys differ by source_manifest, so no dedup) —
    the same vulnerable package reported twice. Now the lockfile is the sole npm
    source when present; the manifest is a fallback only when no lockfile exists.
    """
    (tmp_path / "package.json").write_text(
        '{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}'
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    "node_modules/left-pad": {"version": "1.0.0"},
                    "node_modules/dep-transitive": {"version": "2.0.0"},
                },
            }
        )
    )
    g = build_graph(tmp_path, mode="repo")
    pkgs = [n for n in g.nodes.values() if n.kind == "package"]
    # left-pad (direct) + dep-transitive (transitive), both from the lockfile;
    # the package.json left-pad is suppressed.
    assert len(pkgs) == 2
    left_pad = [n for n in pkgs if "left-pad" in (n.key or "")]
    assert len(left_pad) == 1
    assert left_pad[0].ref is not None
    assert (left_pad[0].ref.extra or {}).get("transitive") is True
    assert "package-lock.json" in (left_pad[0].ref.source_manifest or "")


def test_repo_manifest_only_falls_back_when_no_lockfile(tmp_path):
    """No lockfile present -> the manifest is the fallback source (parity with
    _walk_plugin_implementation_deps' _MANIFEST_FALLBACK)."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "app"\nversion = "1.0.0"\ndependencies = ["requests==2.0.0"]\n'
    )
    g = build_graph(tmp_path, mode="repo")
    pkgs = [n for n in g.nodes.values() if n.kind == "package"]
    assert len(pkgs) == 1
    assert pkgs[0].ref is not None
    assert "pyproject.toml" in (pkgs[0].ref.source_manifest or "")


def test_repo_npm_and_pypi_lockfiles_coexist(tmp_path):
    """Multi-ecosystem dir: npm lockfile + PyPI manifest (no uv.lock) both emit;
    lockfile-preferred is per-ecosystem, not global."""
    (tmp_path / "package.json").write_text(
        '{"name":"app","version":"1","dependencies":{"left-pad":"1.0.0"}}'
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1"},
                    "node_modules/left-pad": {"version": "1.0.0"},
                },
            }
        )
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "app"\nversion = "1"\ndependencies = ["requests==2.0.0"]\n'
    )
    g = build_graph(tmp_path, mode="repo")
    srcs = {
        Path(n.ref.source_manifest).name
        for n in g.nodes.values()
        if n.kind == "package" and n.ref is not None and n.ref.source_manifest
    }
    assert "package-lock.json" in srcs  # npm from lockfile
    assert "pyproject.toml" in srcs  # PyPI from manifest fallback
    assert "package.json" not in srcs  # npm manifest suppressed


def _endpoint_with_symlinked_project_skill(root):
    """Endpoint layout whose project skill is a SYMLINK pointing OUTSIDE the
    project (a real-world setup: a shared skills repo linked into a project)."""
    install_root = root / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )

    project_root = root / "project"
    (project_root / ".claude" / "skills").mkdir(parents=True)

    # The real skill dir lives outside project_root; the project links to it.
    external = root / "external-skills" / "deploy"
    external.mkdir(parents=True)
    (external / "SKILL.md").write_text("---\nname: deploy\ndescription: d\n---\nrun\n")
    (external / "package.json").write_text(
        '{"name":"deploy","version":"1","dependencies":{"lodash":"4.17.20"}}'
    )
    (project_root / ".claude" / "skills" / "deploy").symlink_to(external, target_is_directory=True)

    return install_root, project_root


def test_endpoint_symlinked_project_skill_key_uses_logical_project_path(tmp_path):
    # [bug-fixed] A project skill that is a symlink pointing outside project_root
    # carries a LOGICAL source_manifest under project_root. The normalizer used to
    # .resolve() it first, following the link out of the root, so relative_to()
    # failed and the node key fell back to the machine-specific absolute path.
    # Relativizing the logical path keeps the stable `project/` label.
    install_root, project_root = _endpoint_with_symlinked_project_skill(tmp_path)
    g = build_graph(install_root, mode="endpoint", project_root=project_root)

    skill = next(n for n in g.nodes.values() if n.kind == "skill")
    pkg = next(n for n in g.nodes.values() if n.kind == "package")
    assert skill.key.startswith("project/.claude/skills/deploy/"), skill.key
    assert pkg.key.startswith("project/.claude/skills/deploy/"), pkg.key
    # no absolute machine path leaked into the keys
    assert str(tmp_path) not in skill.key
    assert str(tmp_path) not in pkg.key


def test_endpoint_symlinked_project_skill_key_reproducible_across_roots(tmp_path):
    # The non-target keys must be identical when the SAME layout is built under two
    # different temp roots — the property the logical relativization guarantees.
    root_a = tmp_path / "a"
    root_b = tmp_path / "b"
    root_a.mkdir()
    root_b.mkdir()

    install_a, project_a = _endpoint_with_symlinked_project_skill(root_a)
    install_b, project_b = _endpoint_with_symlinked_project_skill(root_b)

    g_a = build_graph(install_a, mode="endpoint", project_root=project_a)
    g_b = build_graph(install_b, mode="endpoint", project_root=project_b)

    keys_a = sorted(k for k, n in g_a.nodes.items() if n.kind != "target")
    keys_b = sorted(k for k, n in g_b.nodes.items() if n.kind != "target")
    assert keys_a == keys_b
    assert keys_a  # non-empty: the symlinked skill + its dep were discovered


# --- Skill lock source provenance propagated through graph ---


def _skills_lock_entry(source: str = "vercel-labs/agent-skills") -> str:
    return json.dumps(
        {
            "version": 1,
            "skills": {
                "bootstrap": {
                    "source": source,
                    "sourceType": "github",
                    "ref": "main",
                    "skillPath": "skills/bootstrap/SKILL.md",
                    "computedHash": "abcdef1234567890",
                }
            },
        }
    )


def test_endpoint_project_skill_carries_skills_lock_provenance(tmp_path):
    install_root = tmp_path / "claude"
    install_root.mkdir()
    (install_root / "settings.json").write_text("{}")
    (install_root / "plugins").mkdir()
    (install_root / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 1, "plugins": {}})
    )
    project_root = tmp_path / "project"
    skill_dir = project_root / ".claude" / "skills" / "bootstrap"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: bootstrap\ndescription: d\n---\nrun\n")
    (project_root / "skills-lock.json").write_text(_skills_lock_entry())

    g = build_graph(install_root, mode="endpoint", project_root=project_root)
    skill = next(n for n in g.nodes.values() if n.kind == "skill")
    assert skill.ref is not None
    provenance = (skill.ref.extra or {}).get("source_provenance")
    assert provenance is not None, "project skill should carry skills-lock provenance"
    assert provenance["source"] == "vercel-labs/agent-skills"
    assert provenance["source_type"] == "github"


def test_plugin_bundled_skill_does_not_look_up_skills_lock(tmp_path):
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name":"demo","version":"1"}')
    skill_dir = tmp_path / "skills" / "bootstrap"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: bootstrap\ndescription: d\n---\nrun\n")
    # Place a skills-lock.json at the repo root — must NOT be picked up for
    # plugin-bundled skills (those are not project skills and have no lockfile).
    (tmp_path / "skills-lock.json").write_text(_skills_lock_entry())

    g = build_graph(tmp_path, mode="repo")
    skill = next(n for n in g.nodes.values() if n.kind == "skill")
    assert skill.ref is not None
    assert (skill.ref.extra or {}).get("source_provenance") is None


def test_manifest_name_index_skips_node_modules(tmp_path):
    # Finding 1: in endpoint mode include_gitignored=True causes the walk to
    # descend into node_modules/. The index must never return those entries so
    # an external `npx <pkg>` cannot resolve to an installed copy and be
    # mis-attributed as a local self-launch.
    node_mod = tmp_path / "node_modules" / "some-dep"
    node_mod.mkdir(parents=True)
    (node_mod / "package.json").write_text('{"name": "some-dep"}')
    # Also add a legitimate first-party package to confirm it IS indexed.
    (tmp_path / "package.json").write_text('{"name": "my-app"}')
    idx = build_manifest_name_index(tmp_path, include_gitignored=True)
    assert ("npm", "some-dep") not in idx, "node_modules entry must be excluded from name index"
    assert ("npm", "my-app") in idx, "first-party root manifest must still be indexed"
