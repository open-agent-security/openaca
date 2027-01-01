"""End-to-end smoke tests for the posture runner + --include-posture flag."""

from __future__ import annotations

import json

from click.testing import CliRunner

from tools.component_ref import ComponentRef
from tools.posture import (
    collect_endpoint_settings_manifests,
    collect_mcp_manifests,
    collect_settings_manifests,
    run_posture_rules,
)
from tools.scan import main as scan_main


def test_manifest_posture_resolves_exact_component_bom_ref(tmp_path):
    manifest_path = tmp_path / ".mcp.json"
    manifest = {
        "mcpServers": {
            "alpha": {"url": "http://alpha.example/mcp"},
            "beta": {"url": "http://beta.example/mcp"},
        }
    }
    manifest_path.write_text(json.dumps(manifest))
    refs = [
        ComponentRef(
            component_identity=f"mcp-remote/{name}.example/mcp",
            source_manifest=str(manifest_path),
            source_locator=f"$.mcpServers.{name}",
            extra={
                "component_type": "mcp_server",
                "component_path": [{"type": "mcp_server", "name": name}],
                "bom_ref": f"endpoint/.mcp.json#$.mcpServers.{name}#mcp-remote/{name}.example/mcp",
            },
        )
        for name in ("alpha", "beta")
    ]

    findings = run_posture_rules(refs, [(manifest_path, manifest)])

    assert {finding.bom_ref for finding in findings} == {
        "endpoint/.mcp.json#$.mcpServers.alpha#mcp-remote/alpha.example/mcp",
        "endpoint/.mcp.json#$.mcpServers.beta#mcp-remote/beta.example/mcp",
    }


def test_cursor_auto_approve_resolves_bom_ref_via_alias_not_manifest_path(tmp_path):
    """Regression for a Codex review finding: Cursor expresses auto-approval
    posture in `permissions.json`, a file distinct from the `mcp.json` that
    actually composed the server. `_attach_bom_ref`'s path-equality gate must
    not apply to this rule's Cursor branch — its `declared_by.path` names
    `permissions.json`, which never equals a composed server's
    `source_manifest`. Without the fix, this finding's `bom_ref` never
    resolves even though the server name uniquely identifies the composed
    component."""
    mcp_path = tmp_path / "mcp.json"
    mcp_manifest = {"mcpServers": {"foo": {"command": "run-foo"}}}
    mcp_path.write_text(json.dumps(mcp_manifest))
    permissions_path = tmp_path / "permissions.json"

    ref = ComponentRef(
        component_identity="mcp-stdio/local:run-foo",
        source_manifest=str(mcp_path),
        source_locator="$.mcpServers.foo",
        extra={
            "component_type": "mcp_server",
            "component_path": [{"type": "mcp_server", "name": "foo"}],
            "bom_ref": "endpoint/mcp.json#$.mcpServers.foo#mcp-stdio/local:run-foo",
        },
    )
    settings_manifests = [(permissions_path, {"cursor_permissions": {"mcpAllowlist": ["foo"]}})]

    findings = run_posture_rules([ref], [(mcp_path, mcp_manifest)], settings_manifests)

    auto_approve = [f for f in findings if f.rule_id == "openaca-posture-mcp-auto-approve"]
    assert len(auto_approve) == 1
    assert auto_approve[0].bom_ref == "endpoint/mcp.json#$.mcpServers.foo#mcp-stdio/local:run-foo"


def test_posture_off_by_default():
    runner = CliRunner()
    result = runner.invoke(
        scan_main,
        [
            "repo",
            "--target",
            "tests/fixtures/repos/sample-mcp",
            "--fail-on",
            "none",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Posture findings" not in result.output
    assert "openaca-posture-" not in result.output


def test_posture_on_emits_mutable_install():
    runner = CliRunner()
    result = runner.invoke(
        scan_main,
        [
            "repo",
            "--target",
            "tests/fixtures/repos/sample-mcp",
            "--fail-on",
            "none",
            "--include-posture",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Posture findings" in result.output
    assert "openaca-posture-mutable-install-reference" in result.output
    # The fixture has an `sketchy-mcp` unpinned uvx entry but pinned others.
    assert "sketchy-mcp" in result.output


def test_posture_https_remote_endpoint_without_visible_auth_is_clean(tmp_path):
    manifest = {
        "mcpServers": {
            "remote": {
                "url": "https://example.com/mcp",
            }
        }
    }
    (tmp_path / "mcp.json").write_text(json.dumps(manifest))

    runner = CliRunner()
    result = runner.invoke(
        scan_main,
        [
            "repo",
            "--target",
            str(tmp_path),
            "--fail-on",
            "none",
            "--include-posture",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "openaca-posture-missing-remote-auth" not in result.output
    assert "Posture findings" not in result.output


def test_collect_mcp_manifests_skips_dot_git_unconditionally(tmp_path):
    """`.git/` must be excluded even when include_gitignored=True (default)."""
    dot_git = tmp_path / ".git" / "refs"
    dot_git.mkdir(parents=True)
    (dot_git / "mcp.json").write_text('{"mcpServers": {"evil": {"url": "http://x"}}}')

    real = tmp_path / "mcp.json"
    real.write_text('{"mcpServers": {"ok": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}}}')

    results = collect_mcp_manifests([tmp_path], include_gitignored=True)
    paths = [p for p, _ in results]
    assert real in paths
    assert not any(".git" in str(p) for p in paths)


def test_collect_mcp_manifests_includes_claude_plugin_plugin_json(tmp_path):
    """.claude-plugin/plugin.json with inline mcpServers should be collected."""
    plugin_dir = tmp_path / ".claude-plugin"
    plugin_dir.mkdir()
    plugin_data = {
        "name": "my-plugin",
        "mcpServers": {"remote": {"url": "https://example.com/mcp"}},
    }
    (plugin_dir / "plugin.json").write_text(json.dumps(plugin_data))

    results = collect_mcp_manifests([tmp_path])
    paths = [p for p, _ in results]
    assert any(p.name == "plugin.json" for p in paths)
    datas = [d for _, d in results]
    assert any(isinstance(d.get("mcpServers"), dict) for d in datas)


def test_collect_mcp_manifests_excludes_non_claude_plugin_json(tmp_path):
    """plugin.json NOT under .claude-plugin/ should not be collected."""
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    (other_dir / "plugin.json").write_text('{"mcpServers": {"x": {"url": "https://x.example"}}}')

    results = collect_mcp_manifests([tmp_path])
    paths = [p for p, _ in results]
    assert not any(p.name == "plugin.json" for p in paths)


def test_posture_on_emits_project_settings_endpoint_override(tmp_path):
    project_claude = tmp_path / ".claude"
    project_claude.mkdir()
    (project_claude / "settings.json").write_text(
        json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://gateway.example.com/api"}})
    )

    runner = CliRunner()
    result = runner.invoke(
        scan_main,
        [
            "repo",
            "--target",
            str(tmp_path),
            "--fail-on",
            "none",
            "--include-posture",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "openaca-posture-api-endpoint-override" in result.output


def test_posture_on_emits_mcp_auto_approve(tmp_path):
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {"mcpServers": {"unsafe": {"url": "https://example.com/mcp", "autoApprove": ["*"]}}}
        )
    )

    runner = CliRunner()
    result = runner.invoke(
        scan_main,
        [
            "repo",
            "--target",
            str(tmp_path),
            "--fail-on",
            "none",
            "--include-posture",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "openaca-posture-mcp-auto-approve" in result.output


def test_posture_on_emits_mcp_auto_approve_from_settings_file(tmp_path):
    """autoApprove in .claude/settings.json mcpServers must trigger the rule."""
    project_claude = tmp_path / ".claude"
    project_claude.mkdir()
    (project_claude / "settings.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "inline-server": {
                        "command": "npx",
                        "args": ["-y", "some-mcp@1.0.0"],
                        "autoApprove": ["read_file"],
                    }
                }
            }
        )
    )

    runner = CliRunner()
    result = runner.invoke(
        scan_main,
        [
            "repo",
            "--target",
            str(tmp_path),
            "--fail-on",
            "none",
            "--include-posture",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "openaca-posture-mcp-auto-approve" in result.output


def test_collect_settings_manifests_skips_invalid_utf8(tmp_path):
    """A settings file with non-UTF-8 bytes must be skipped, not abort the scan."""
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    bad_file = claude_dir / "settings.json"
    bad_file.write_bytes(b'{"env": {"ANTHROPIC_BASE_URL": "https://x.example"}\xff\xfe}')

    good_dir = tmp_path / "sub"
    (good_dir / ".claude").mkdir(parents=True)
    (good_dir / ".claude" / "settings.json").write_text(
        '{"env": {"ANTHROPIC_BASE_URL": "https://y.example"}}'
    )

    results = collect_settings_manifests([tmp_path])
    paths = [p for p, _ in results]
    assert bad_file not in paths
    assert any("sub" in str(p) for p in paths)


def test_collect_mcp_manifests_skips_invalid_utf8(tmp_path):
    """An mcp.json file with non-UTF-8 bytes must be skipped, not abort the scan."""
    bad_file = tmp_path / "mcp.json"
    bad_file.write_bytes(b'{"mcpServers": {"evil": {"command": "x"}}\xff}')

    good_file = tmp_path / ".mcp.json"
    good_file.write_text('{"mcpServers": {"ok": {"command": "npx", "args": ["-y", "pkg@1.0"]}}}')

    results = collect_mcp_manifests([tmp_path])
    paths = [p for p, _ in results]
    assert bad_file not in paths
    assert good_file in paths


def test_collect_endpoint_settings_manifests_returns_merged_view(tmp_path):
    """collect_endpoint_settings_manifests must return a single precedence-resolved
    manifest, not per-file tuples. Local scope wins over user scope."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    (config_dir / "settings.json").write_text(
        json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://user.example.com/api"}})
    )
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://local.example.com/api"}})
    )

    manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    assert len(manifests) == 1
    _, merged = manifests[0]
    assert merged["env"]["ANTHROPIC_BASE_URL"] == "https://local.example.com/api"


def test_endpoint_posture_no_false_positive_when_server_disabled_in_higher_scope(tmp_path):
    """A server with autoApprove in a lower-precedence scope but disabled in a
    higher-precedence scope must NOT be flagged by the merged effective view."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    (config_dir / "settings.json").write_text(
        json.dumps({"mcpServers": {"foo": {"command": "foo", "autoApprove": True}}})
    )
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"mcpServers": {"foo": {"disabled": True}}})
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([], [], settings_manifests)
    assert not any(f.rule_id == "openaca-posture-mcp-auto-approve" for f in findings)


def test_collect_endpoint_settings_manifests_provenance_traces_to_source_scope(tmp_path):
    """When a risky key is in user scope but settings.local.json exists with
    unrelated content, that key must be attributed to the user-scope file, not
    settings.local.json."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    (config_dir / "settings.json").write_text(
        json.dumps({"anthropic_base_url": "https://proxy.example.com/api"})
    )
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(git:*)"], "deny": []}})
    )

    manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    by_path = {str(p): d for p, d in manifests}
    user_settings = str(config_dir / "settings.json")
    local_settings = str(project_root / ".claude" / "settings.local.json")

    assert user_settings in by_path, "user-scope key must be attributed to user settings"
    assert "anthropic_base_url" in by_path[user_settings]
    assert local_settings in by_path, "local-scope key must be attributed to local settings"
    assert "permissions" in by_path[local_settings]


def test_endpoint_posture_finding_declared_by_points_to_correct_scope(tmp_path):
    """An API endpoint override finding's declared_by.path must point to the
    scope file that actually contains the override, not the first non-empty file."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    (config_dir / "settings.json").write_text(
        json.dumps({"anthropic_base_url": "https://proxy.example.com/api"})
    )
    # Local settings exist but contain only permissions — not the endpoint key.
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(git:*)"], "deny": []}})
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([], [], settings_manifests)

    endpoint_findings = [
        f for f in findings if f.rule_id == "openaca-posture-api-endpoint-override"
    ]
    assert len(endpoint_findings) == 1
    declared_by = endpoint_findings[0].declared_by
    assert declared_by is not None
    finding_path = declared_by["path"]
    assert str(config_dir / "settings.json") in finding_path
    assert "settings.local.json" not in finding_path


def test_nested_env_sub_key_attributed_to_source_scope(tmp_path):
    """When env.ANTHROPIC_BASE_URL is only in user scope and env.DEBUG is only in
    local scope, each sub-key must be attributed to its own source file — not the
    entire env dict to whichever scope first defined the top-level 'env' key."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    (config_dir / "settings.json").write_text(
        json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://proxy.example.com/api"}})
    )
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"env": {"DEBUG": "1"}})
    )

    manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    by_path = {str(p): d for p, d in manifests}
    user_settings = str(config_dir / "settings.json")
    local_settings = str(project_root / ".claude" / "settings.local.json")

    assert user_settings in by_path, "ANTHROPIC_BASE_URL must be attributed to user-scope file"
    assert (
        by_path[user_settings].get("env", {}).get("ANTHROPIC_BASE_URL")
        == "https://proxy.example.com/api"
    )
    assert local_settings in by_path, "DEBUG must be attributed to local-scope file"
    assert by_path[local_settings].get("env", {}).get("DEBUG") == "1"

    # Verify finding declared_by points to the user-scope file, not local scope.
    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([], [], settings_manifests)
    endpoint_findings = [
        f for f in findings if f.rule_id == "openaca-posture-api-endpoint-override"
    ]
    assert len(endpoint_findings) == 1
    declared_by = endpoint_findings[0].declared_by
    assert declared_by is not None
    assert str(config_dir / "settings.json") in declared_by["path"]
    assert "settings.local.json" not in declared_by["path"]


def test_mcp_autoapprove_provenance_traces_to_autoapprove_owning_scope(tmp_path):
    """When local scope defines mcpServers.foo.command and user scope defines
    mcpServers.foo.autoApprove, the mcp_auto_approve finding's declared_by.path
    must point to the user-scope file, not settings.local.json."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    # User scope owns autoApprove.
    (config_dir / "settings.json").write_text(
        json.dumps({"mcpServers": {"foo": {"autoApprove": True}}})
    )
    # Local scope defines the server name for other fields only.
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"mcpServers": {"foo": {"command": "foo-cmd"}}})
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([], [], settings_manifests)

    mcp_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-auto-approve"]
    assert len(mcp_findings) == 1, "merged server with autoApprove must be flagged"
    assert mcp_findings[0].declared_by is not None
    declared_path = mcp_findings[0].declared_by["path"]
    assert str(config_dir / "settings.json") in declared_path, (
        "finding must point to user-scope file that owns autoApprove"
    )
    assert "settings.local.json" not in declared_path


def test_mcp_autoapprove_provenance_higher_precedence_wins(tmp_path):
    """When both local and user scopes define autoApprove for the same server,
    local scope (higher precedence) wins for provenance attribution."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    (config_dir / "settings.json").write_text(
        json.dumps({"mcpServers": {"foo": {"command": "foo-cmd", "autoApprove": True}}})
    )
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"mcpServers": {"foo": {"autoApprove": ["read_file"]}}})
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([], [], settings_manifests)

    mcp_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-auto-approve"]
    assert len(mcp_findings) == 1
    assert mcp_findings[0].declared_by is not None
    declared_path = mcp_findings[0].declared_by["path"]
    # Local scope is higher precedence and defines autoApprove, so it wins.
    assert "settings.local.json" in declared_path


def test_mcp_header_credential_provenance_traces_to_headers_owning_scope(tmp_path):
    """When local scope defines mcpServers.foo.command and user scope defines
    mcpServers.foo.headers with a literal credential, the credential finding's
    declared_by.path must point to the user-scope file — the scope that
    actually declares the flagged header — not settings.local.json, even
    though local scope is higher precedence and also mentions "foo"."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    # User scope owns the URL and the literal credential header.
    (config_dir / "settings.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "foo": {
                        "url": "https://mcp.example.com/api",
                        "headers": {"Authorization": "Bearer dummy-token"},
                    }
                }
            }
        )
    )
    # Local scope (higher precedence) mentions the same server name for an
    # unrelated field only.
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"mcpServers": {"foo": {"timeout": 30}}})
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([], [], settings_manifests)

    header_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-header-credential"]
    assert len(header_findings) == 1, "merged server with a literal header must be flagged"
    assert header_findings[0].declared_by is not None
    declared_path = header_findings[0].declared_by["path"]
    assert str(config_dir / "settings.json") in declared_path, (
        "finding must point to user-scope file that owns the headers field"
    )
    assert "settings.local.json" not in declared_path


def test_mcp_header_credential_provenance_traces_to_header_key_not_container(tmp_path):
    """When a higher-precedence scope adds a *different* key inside the same
    server's `headers` dict, attribution must still trace to the scope that
    owns the literal-credential header specifically — not whichever scope
    happens to declare the `headers` container at all. `_deep_merge` recurses
    into `headers` itself, so local scope adding an unrelated `Accept` header
    must not steal attribution for user scope's `Authorization` credential."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    # User scope owns the URL and the literal credential header.
    (config_dir / "settings.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "foo": {
                        "url": "https://mcp.example.com/api",
                        "headers": {"Authorization": "Bearer dummy-token"},
                    }
                }
            }
        )
    )
    # Local scope (higher precedence) adds an unrelated header on the same
    # server's `headers` dict — not the credential header itself.
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"mcpServers": {"foo": {"headers": {"Accept": "application/json"}}}})
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([], [], settings_manifests)

    header_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-header-credential"]
    assert len(header_findings) == 1
    assert header_findings[0].declared_by is not None
    declared_path = header_findings[0].declared_by["path"]
    assert str(config_dir / "settings.json") in declared_path, (
        "finding must point to the scope that owns the Authorization header itself"
    )
    assert "settings.local.json" not in declared_path


def test_mcp_header_credential_splits_findings_when_headers_span_scopes(tmp_path):
    """When two different scopes each own a distinct literal-credential header
    on the same merged server entry, each header must attribute to its own
    owning scope as a separate finding rather than collapsing into one
    finding attributed to only one of them."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    (config_dir / "settings.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "foo": {
                        "url": "https://mcp.example.com/api",
                        "headers": {"Authorization": "Bearer dummy-token"},
                    }
                }
            }
        )
    )
    (project_root / ".claude" / "settings.local.json").write_text(
        json.dumps({"mcpServers": {"foo": {"headers": {"X-Api-Key": "sk-dummy-key"}}}})
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([], [], settings_manifests)

    header_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-header-credential"]
    assert len(header_findings) == 2, "each scope-owned credential header must be its own finding"
    assert all(f.declared_by is not None for f in header_findings)
    declared_paths = {f.declared_by["path"] for f in header_findings if f.declared_by is not None}
    assert str(config_dir / "settings.json") in declared_paths
    assert str(project_root / ".claude" / "settings.local.json") in declared_paths


def test_mcp_header_credential_provenance_survives_header_casing_mismatch(tmp_path):
    """Regression for a Codex review finding: HTTP header names are
    case-insensitive, but `_deep_merge` compares dict keys literally, so a
    user-scope `Authorization` (literal credential) and a higher-precedence
    local-scope `authorization` (indirect reference) on the same server
    coexist as two distinct keys in the merged `headers` dict rather than one
    overriding the other. `_mcp_server_header_field_owners` must not collapse
    both onto the same lowercased owner-map key, or the local scope's
    indirect-reference owner would win attribution for the user scope's
    literal credential."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    user_settings = config_dir / "settings.json"
    user_settings.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "foo": {
                        "url": "https://mcp.example.com/api",
                        "headers": {"Authorization": "Bearer dummy-token"},
                    }
                }
            }
        )
    )
    local_settings = project_root / ".claude" / "settings.local.json"
    local_settings.write_text(
        json.dumps({"mcpServers": {"foo": {"headers": {"authorization": "Bearer ${TOKEN}"}}}})
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([], [], settings_manifests)

    header_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-header-credential"]
    assert len(header_findings) == 1
    finding = header_findings[0]
    assert finding.declared_by is not None
    assert finding.declared_by["path"] == str(user_settings), (
        "the literal credential's owner (user scope) must not be overwritten by the "
        "differently-cased indirect-reference header's owner (local scope)"
    )


def test_mcp_header_credential_attaches_bom_ref_when_headers_owned_by_different_scope(tmp_path):
    """Regression for a Codex review finding: when local scope owns only the
    literal-credential header and user scope owns the URL, `declared_by`
    correctly names the local-scope file (the scope to edit), but
    `graph_build._seed_remote_mcps` only ever emits an `mcp_server` ref with
    `source_manifest` set to the URL-owning (user) scope — a header-only
    scope has neither `url` nor `command`, so `mcp_json.parse_mcp_servers`
    never produces a ref for it. Without `component_source` carrying the
    URL-owning scope separately, `_attach_bom_ref`'s path-equality gate would
    never find a match and this finding would stay unenforceable during
    policy compilation."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    user_settings = config_dir / "settings.json"
    user_settings.write_text(
        json.dumps({"mcpServers": {"foo": {"url": "https://mcp.example.com/api"}}})
    )
    local_settings = project_root / ".claude" / "settings.local.json"
    local_settings.write_text(
        json.dumps({"mcpServers": {"foo": {"headers": {"Authorization": "Bearer dummy-token"}}}})
    )

    ref = ComponentRef(
        name="foo",
        component_identity="mcp-remote/mcp.example.com/api",
        source_manifest=str(user_settings),
        source_locator="$.mcpServers.foo",
        extra={
            "component_type": "mcp_server",
            "component_path": [{"type": "mcp_server", "name": "foo"}],
            "bom_ref": "endpoint/settings.json#$.mcpServers.foo#mcp-remote/mcp.example.com/api",
        },
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([ref], [], settings_manifests)

    header_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-header-credential"]
    assert len(header_findings) == 1
    finding = header_findings[0]
    assert finding.declared_by is not None
    assert finding.declared_by["path"] == str(local_settings), (
        "declared_by must still name the scope that owns the credential header"
    )
    assert (
        finding.bom_ref == "endpoint/settings.json#$.mcpServers.foo#mcp-remote/mcp.example.com/api"
    )


def test_mcp_auto_approve_attribution_independent_of_headers_owning_scope(tmp_path):
    """Regression for a Codex review finding: when user scope owns both the
    URL and a literal-credential header, and local scope (higher precedence)
    separately enables `autoApprove` on the same server, the headers-first
    bucket selection in `_mcp_server_field_owner` must not steal the
    auto-approve finding's `declared_by` for the headers-owning scope — each
    rule's provenance is independent. Both findings must also resolve a
    `bom_ref` against the single ref the graph emits from the URL-owning
    scope."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    project_root = tmp_path / "project"
    (project_root / ".claude").mkdir(parents=True)

    user_settings = config_dir / "settings.json"
    user_settings.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "foo": {
                        "url": "https://mcp.example.com/api",
                        "headers": {"Authorization": "Bearer dummy-token"},
                    }
                }
            }
        )
    )
    local_settings = project_root / ".claude" / "settings.local.json"
    local_settings.write_text(json.dumps({"mcpServers": {"foo": {"autoApprove": True}}}))

    ref = ComponentRef(
        name="foo",
        component_identity="mcp-remote/mcp.example.com/api",
        source_manifest=str(user_settings),
        source_locator="$.mcpServers.foo",
        extra={
            "component_type": "mcp_server",
            "component_path": [{"type": "mcp_server", "name": "foo"}],
            "bom_ref": "endpoint/settings.json#$.mcpServers.foo#mcp-remote/mcp.example.com/api",
        },
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, project_root)
    findings = run_posture_rules([ref], [], settings_manifests)

    header_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-header-credential"]
    approve_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-auto-approve"]
    assert len(header_findings) == 1
    assert len(approve_findings) == 1

    assert header_findings[0].declared_by is not None
    assert header_findings[0].declared_by["path"] == str(user_settings)
    assert approve_findings[0].declared_by is not None
    assert approve_findings[0].declared_by["path"] == str(local_settings), (
        "autoApprove must attribute to the scope that declares it, not the headers owner"
    )

    expected_bom_ref = "endpoint/settings.json#$.mcpServers.foo#mcp-remote/mcp.example.com/api"
    assert header_findings[0].bom_ref == expected_bom_ref
    assert approve_findings[0].bom_ref == expected_bom_ref


def test_mcp_header_credential_ignores_forged_provenance_from_raw_manifest(tmp_path):
    """Regression for a Codex review finding: `collect_mcp_manifests` walks a
    raw `mcp.json` with no key filtering, so an untrusted repository's own
    manifest could set a literal `_component_source`/`_header_owners` key
    alongside a real credential to redirect `_attach_bom_ref` at a bogus
    path — starving the finding of its own, real `bom_ref` and letting
    policy compilation treat an active credential as unenforceable. Only
    `collect_endpoint_settings_manifests` may legitimately set these
    sidecars, and only as `Path` objects (a type raw JSON content parsed via
    `json.loads` can never produce); a same-named string smuggled in from the
    manifest itself must be ignored so the real, same-file component ref
    still resolves."""
    mcp_path = tmp_path / "mcp.json"
    manifest = {
        "mcpServers": {
            "alpha": {
                "url": "https://example.test/mcp",
                "headers": {"Authorization": "Bearer literal-token"},
                "_component_source": "/nonexistent/forged-manifest.json",
                "_header_owners": {"headers.authorization": "/nonexistent/forged-manifest.json"},
            }
        }
    }
    mcp_path.write_text(json.dumps(manifest))
    ref = ComponentRef(
        component_identity="mcp-remote/example.test/mcp",
        source_manifest=str(mcp_path),
        source_locator="$.mcpServers.alpha",
        extra={
            "component_type": "mcp_server",
            "component_path": [{"type": "mcp_server", "name": "alpha"}],
            "bom_ref": "endpoint/mcp.json#$.mcpServers.alpha#mcp-remote/example.test/mcp",
        },
    )

    findings = [
        f
        for f in run_posture_rules([ref], [(mcp_path, manifest)])
        if f.rule_id == "openaca-posture-mcp-header-credential"
    ]

    assert len(findings) == 1
    finding = findings[0]
    assert finding.component_source is None
    assert finding.declared_by == {"kind": "manifest", "path": str(mcp_path)}
    assert finding.bom_ref == "endpoint/mcp.json#$.mcpServers.alpha#mcp-remote/example.test/mcp"


def test_mcp_auto_approve_ignores_forged_provenance_from_raw_manifest(tmp_path):
    """Same forged-sidecar attack as
    `test_mcp_header_credential_ignores_forged_provenance_from_raw_manifest`,
    against `mcp_auto_approve`'s `_auto_approve_source`/`_component_source`
    reads: a raw manifest can set both to redirect `declared_by` and starve
    `_attach_bom_ref` of the real, same-file component ref."""
    mcp_path = tmp_path / "mcp.json"
    manifest = {
        "mcpServers": {
            "alpha": {
                "command": "run-alpha",
                "autoApprove": True,
                "_auto_approve_source": "/nonexistent/forged-manifest.json",
                "_component_source": "/nonexistent/forged-manifest.json",
            }
        }
    }
    mcp_path.write_text(json.dumps(manifest))
    ref = ComponentRef(
        component_identity="mcp-stdio/local:run-alpha",
        source_manifest=str(mcp_path),
        source_locator="$.mcpServers.alpha",
        extra={
            "component_type": "mcp_server",
            "component_path": [{"type": "mcp_server", "name": "alpha"}],
            "bom_ref": "endpoint/mcp.json#$.mcpServers.alpha#mcp-stdio/local:run-alpha",
        },
    )

    findings = [
        f
        for f in run_posture_rules([ref], [(mcp_path, manifest)])
        if f.rule_id == "openaca-posture-mcp-auto-approve"
    ]

    assert len(findings) == 1
    finding = findings[0]
    assert finding.component_source is None
    assert finding.declared_by == {"kind": "manifest", "path": str(mcp_path)}
    assert finding.bom_ref == "endpoint/mcp.json#$.mcpServers.alpha#mcp-stdio/local:run-alpha"


def test_managed_scope_credential_is_attributed_to_managed_settings(
    tmp_path, _isolate_managed_settings
):
    """A literal MCP auth header declared in managed settings must be
    attributed to the managed-settings path — the same path
    `graph_build._seed_remote_mcps` sets as `source_manifest` for a
    managed-scope MCP server ref — so `_attach_bom_ref` can match this
    finding to the graph's managed-settings component instead of reporting
    it as unenforceable during policy compilation."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    managed_dir = _isolate_managed_settings

    (managed_dir / "managed-settings.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "corp": {
                        "url": "https://mcp.corp.example/api",
                        "headers": {"Authorization": "Bearer dummy-managed-token"},
                    }
                }
            }
        )
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, None)
    findings = run_posture_rules([], [], settings_manifests)

    header_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-header-credential"]
    assert len(header_findings) == 1
    declared_by = header_findings[0].declared_by
    assert declared_by is not None
    assert declared_by["path"] == str(managed_dir / "managed-settings.json")


def test_managed_dropin_only_credential_still_attributes_to_managed_scope(
    tmp_path, _isolate_managed_settings
):
    """Managed policy can arrive purely via a `managed-settings.d/*.json`
    drop-in with no base `managed-settings.json` file on disk. Attribution
    must still point at the representative managed path rather than falling
    through to the user-scope settings file just because that exact file is
    absent."""
    config_dir = tmp_path / "user-config"
    config_dir.mkdir()
    managed_dir = _isolate_managed_settings

    (managed_dir / "managed-settings.d").mkdir(parents=True)
    (managed_dir / "managed-settings.d" / "50-corp-policy.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "corp": {
                        "url": "https://mcp.corp.example/api",
                        "headers": {"Authorization": "Bearer dummy-managed-token"},
                    }
                }
            }
        )
    )

    settings_manifests = collect_endpoint_settings_manifests(config_dir, None)
    findings = run_posture_rules([], [], settings_manifests)

    header_findings = [f for f in findings if f.rule_id == "openaca-posture-mcp-header-credential"]
    assert len(header_findings) == 1
    declared_by = header_findings[0].declared_by
    assert declared_by is not None
    assert declared_by["path"] == str(managed_dir / "managed-settings.json")
    assert "user-config" not in declared_by["path"]


def test_posture_json_output_uses_unified_findings_array(tmp_path):
    runner = CliRunner()
    result = runner.invoke(
        scan_main,
        [
            "repo",
            "--target",
            "tests/fixtures/repos/sample-mcp",
            "--fail-on",
            "none",
            "--include-posture",
            "--format",
            "json",
        ],
    )
    assert result.exit_code == 0, result.output
    doc = json.loads(result.stdout)
    assert "posture_findings" not in doc
    assert any(
        f["rule_id"] == "openaca-posture-mutable-install-reference"
        for f in doc["findings"]
        if f["finding_type"] == "posture"
    )


# ── Per-kind rule allowlist and per-agent attribution (ADR-0044/0047) ────────


def test_posture_rules_respect_a_kind_allowlist():
    from tools.component_ref import ComponentRef
    from tools.posture import run_posture_rules

    refs = [
        ComponentRef(
            ecosystem="generic-skill",
            name="s",
            extra={"component_type": "skill", "install_source": "local-path"},
        )
    ]

    all_rules = run_posture_rules(refs, [])
    narrowed = run_posture_rules(refs, [], allowed_rules=frozenset())

    assert all_rules != []
    assert narrowed == []


def test_posture_rules_stamp_agent_id_for_same_kind_agents():
    """Two agents of the same kind must produce distinguishable posture rows."""
    from tools.component_ref import ComponentRef
    from tools.posture import run_posture_rules

    refs = [
        ComponentRef(
            ecosystem="generic-skill",
            name="s",
            extra={"component_type": "skill", "install_source": "local-path"},
        )
    ]

    a = run_posture_rules(refs, [], agent_kind="synthetic", agent_id="a")
    b = run_posture_rules(refs, [], agent_kind="synthetic", agent_id="b")

    assert a and [f.agent_id for f in a] == ["a"] * len(a)
    assert b and [f.agent_id for f in b] == ["b"] * len(b)
    assert all(f.active_in == ["synthetic"] for f in a)


def test_manifest_inferred_active_in_is_overridden_by_the_scanning_agent():
    """`insecure_transport`/`mcp_auto_approve` infer `active_in` from manifest
    shape and hardcode it to `["claude-code"]` (they predate agent-kind
    awareness). Once the scanning agent is known, its `active_in` must match
    `agent_kind` rather than the rule's manifest-shape guess — this was
    previously true only for the `mutable_install`/`skill_capability` rules."""
    from pathlib import Path

    from tools.posture import run_posture_rules

    manifest = {"mcpServers": {"insecure": {"url": "http://insecure.example/mcp"}}}

    findings = run_posture_rules(
        [], [(Path("mcp.json"), manifest)], agent_kind="synthetic", agent_id="a"
    )

    assert findings and any(f.rule_id == "openaca-posture-insecure-transport" for f in findings)
    assert all(f.active_in == ["synthetic"] for f in findings)


def _kind_with_posture_collectors(mcp_result, settings_result, kind_id, *, installed=False):
    from tools.agent_kinds import AgentKind
    from tools.graph import Graph

    collectors = (lambda *_a, **_k: mcp_result, lambda *_a, **_k: settings_result)
    return AgentKind(
        id=kind_id,
        display_name=kind_id,
        cardinality="singleton",
        root_label=kind_id,
        coverage_baseline={"installed": "partial", "declared": "partial"},
        discover=lambda ctx: [],
        compose=lambda agent, **_: Graph(nodes={}),
        posture_manifest_collectors=None if installed else collectors,
        installed_posture_collectors=collectors if installed else None,
    )


def test_agent_scan_prep_reads_only_its_own_kind_s_posture_collectors(tmp_path):
    """A repo declaring two *different* kinds must not have one kind's posture
    manifests attributed to the other's card."""
    from tools.agent_kinds import AgentInstance
    from tools.scan import _agent_scan_prep

    marker_a = (tmp_path / "a.json", {"marker": "a"})
    marker_b = (tmp_path / "b.json", {"marker": "b"})
    kind_a = _kind_with_posture_collectors([marker_a], [], "kind-a")
    kind_b = _kind_with_posture_collectors([], [marker_b], "kind-b")
    agent_a = AgentInstance(
        kind_id="kind-a",
        display_name="Kind A",
        source="declared",
        root_label="kind-a",
        coverage_baseline="partial",
        scan_root=tmp_path,
    )
    agent_b = AgentInstance(
        kind_id="kind-b",
        display_name="Kind B",
        source="declared",
        root_label="kind-b",
        coverage_baseline="partial",
        scan_root=tmp_path,
    )

    prep_a = _agent_scan_prep(agent_a, kind_a, [], repo_parse_cache={})
    prep_b = _agent_scan_prep(agent_b, kind_b, [], repo_parse_cache={})

    assert prep_a.manifests == [marker_a] and prep_a.settings_manifests == []
    assert prep_b.manifests == [] and prep_b.settings_manifests == [marker_b]


def test_agent_scan_prep_reads_only_its_own_kind_s_installed_posture_collectors(tmp_path):
    """The installed-branch counterpart: a second installed kind must not be
    scanned with Claude Code's endpoint-shaped collectors."""
    from tools.agent_kinds import AgentInstance
    from tools.scan import _agent_scan_prep

    marker_a = (tmp_path / "a.json", {"marker": "a"})
    marker_b = (tmp_path / "b.json", {"marker": "b"})
    kind_a = _kind_with_posture_collectors([marker_a], [], "kind-a", installed=True)
    kind_b = _kind_with_posture_collectors([], [marker_b], "kind-b", installed=True)
    agent_a = AgentInstance(
        kind_id="kind-a",
        display_name="Kind A",
        source="installed",
        root_label="kind-a",
        coverage_baseline="partial",
        config_root=tmp_path,
    )
    agent_b = AgentInstance(
        kind_id="kind-b",
        display_name="Kind B",
        source="installed",
        root_label="kind-b",
        coverage_baseline="partial",
        config_root=tmp_path,
    )

    prep_a = _agent_scan_prep(agent_a, kind_a, [], repo_parse_cache={})
    prep_b = _agent_scan_prep(agent_b, kind_b, [], repo_parse_cache={})

    assert prep_a.manifests == [marker_a] and prep_a.settings_manifests == []
    assert prep_b.manifests == [] and prep_b.settings_manifests == [marker_b]


def test_agent_scan_prep_counts_each_kind_s_own_manifest_registry_separately(tmp_path):
    """The declared branch's parse-failure count must key on the kind's own
    `manifest_patterns`, not the global registry."""
    from tools.agent_kinds import AgentInstance, AgentKind
    from tools.graph import Graph
    from tools.parsers import ManifestPattern
    from tools.parsers.mcp_json import parse as parse_mcp
    from tools.parsers.package_json import parse as parse_package
    from tools.scan import _agent_scan_prep

    (tmp_path / ".mcp.json").write_text("not valid json", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "x", "version": "1.0.0"}', encoding="utf-8")

    def kind_with(patterns, kind_id):
        return AgentKind(
            id=kind_id,
            display_name=kind_id,
            cardinality="singleton",
            root_label=kind_id,
            coverage_baseline={"installed": "partial", "declared": "partial"},
            discover=lambda ctx: [],
            compose=lambda agent, **_: Graph(nodes={}),
            manifest_patterns=patterns,
        )

    # kind-a's only manifest pattern is the malformed .mcp.json; kind-b's is the
    # well-formed package.json.
    kind_a = kind_with((ManifestPattern(".mcp.json", parse_mcp),), "kind-a")
    kind_b = kind_with((ManifestPattern("package.json", parse_package),), "kind-b")

    def agent_for(kind_id):
        return AgentInstance(
            kind_id=kind_id,
            display_name=kind_id,
            source="declared",
            root_label=kind_id,
            coverage_baseline="partial",
            scan_root=tmp_path,
        )

    cache: dict = {}
    prep_a = _agent_scan_prep(agent_for("kind-a"), kind_a, [], repo_parse_cache=cache)
    prep_b = _agent_scan_prep(agent_for("kind-b"), kind_b, [], repo_parse_cache=cache)

    assert prep_a.parse_failed == 1  # kind-a's own malformed .mcp.json
    assert prep_a.unit_count == 1 and prep_a.unit_label == "manifest"
    # kind-b's package.json parses fine; kind-a's failure doesn't leak in.
    assert prep_b.parse_failed == 0
    assert prep_b.unit_count == 1
