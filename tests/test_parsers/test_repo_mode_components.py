"""Plan 008 Task 6: repo-mode component inventory.

The same parsers that fire in endpoint mode also fire in repo mode via the
manifest registry, so a repo declaring `.claude/skills/`, `.claude/commands/`,
or `.claude/agents/` produces inventory components. Repo declarations are
not "via a plugin"; they're declared by the repo itself, so attribution
is None.
"""

import json
from pathlib import Path

from tools.parsers import flatten_grouped, parse_repo_grouped

REPOS = Path(__file__).parent.parent / "fixtures" / "repos"


def _repo_refs(root: Path):
    grouped, _ = parse_repo_grouped(root)
    return flatten_grouped(grouped)


def test_repo_mode_emits_declared_skill():
    refs = _repo_refs(REPOS / "declared-components")
    skill_refs = [r for r in refs if r.extra.get("component_type") == "skill"]
    assert len(skill_refs) == 1
    assert skill_refs[0].name == "bootstrap"
    assert skill_refs[0].version == "1.0.0"
    assert skill_refs[0].component_identity == "skill/bootstrap@1.0.0"


def test_repo_mode_emits_declared_command():
    refs = _repo_refs(REPOS / "declared-components")
    cmd_refs = [r for r in refs if r.extra.get("component_type") == "command"]
    assert len(cmd_refs) == 1
    assert cmd_refs[0].component_identity == "claude-command/deploy"


def test_repo_mode_emits_declared_agent_with_frontmatter_name_override():
    """The fixture's agent file is named `reviewer.md` but the frontmatter
    declares `name: code-reviewer`. Identity should use the declared name."""
    refs = _repo_refs(REPOS / "declared-components")
    agent_refs = [r for r in refs if r.extra.get("component_type") == "agent"]
    assert len(agent_refs) == 1
    assert agent_refs[0].component_identity == "claude-agent/code-reviewer"


def test_repo_mode_emits_nested_declared_skill(tmp_path):
    skill_dir = tmp_path / "packages" / "frontend" / ".claude" / "skills" / "ui-review"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: ui-review\nmetadata:\n  version: 1.0.0\n---\nreview ui\n"
    )

    refs = _repo_refs(tmp_path)

    assert any(r.component_identity == "skill/ui-review@1.0.0" for r in refs)


def test_repo_mode_emits_nested_declared_command(tmp_path):
    command_dir = tmp_path / ".claude" / "commands" / "frontend"
    command_dir.mkdir(parents=True)
    (command_dir / "component.md").write_text("build component\n")

    refs = _repo_refs(tmp_path)

    assert any(r.component_identity == "claude-command/component" for r in refs)


def test_repo_mode_emits_nested_declared_agent(tmp_path):
    agent_dir = tmp_path / ".claude" / "agents" / "review"
    agent_dir.mkdir(parents=True)
    (agent_dir / "code.md").write_text("---\nname: code-reviewer\n---\nreview\n")

    refs = _repo_refs(tmp_path)

    assert any(r.component_identity == "claude-agent/code-reviewer" for r in refs)


def test_repo_mode_dedupes_mcp_when_plugin_json_string_path_overlaps():
    """The sample-plugin-string-mcp fixture has BOTH a .mcp.json at root AND
    a plugin.json that points at the same file via `mcpServers: "./.mcp.json"`.
    The registry walks both paths; without dedup, the same npm package would
    emit twice. flatten_grouped must dedup so matching and
    SARIF report each component once."""
    refs = _repo_refs(REPOS / "sample-plugin-string-mcp")
    npm_refs = [r for r in refs if r.ecosystem == "npm" and r.name == "@example/test-mcp"]
    # Exactly one ref despite two discovery paths.
    assert len(npm_refs) == 1


def test_repo_mode_dedupes_mcp_with_relative_target(monkeypatch):
    """Dedup must work even when --target is a relative path.

    With a relative root, the direct rglob hit of .mcp.json produces a
    relative source_manifest string. `resolve_within` resolves the path a
    plugin `mcpServers` string names, so that string is absolute. Without
    an absolute key in `flatten_grouped`, the duplicate leaks through."""
    monkeypatch.chdir(REPOS)
    refs = _repo_refs(Path("sample-plugin-string-mcp"))
    npm_refs = [r for r in refs if r.ecosystem == "npm" and r.name == "@example/test-mcp"]
    assert len(npm_refs) == 1


def test_flatten_grouped_collapses_duplicate_discovery_paths(tmp_path):
    """When the same MCP component is discovered twice — once directly and once
    via a plugin.json string-path mcpServers — flatten_grouped must collapse the
    two discovery paths to a single ref. Attribution is no longer a ref field
    (it is derived from the graph), so first-seen wins on the dedup key."""
    mcp_file = tmp_path / ".mcp.json"
    mcp_file.write_text(
        json.dumps({"mcpServers": {"svc": {"command": "npx", "args": ["-y", "@example/svc@2.0"]}}})
    )
    plugin_dir = tmp_path / ".claude-plugin"
    plugin_dir.mkdir()
    (plugin_dir / "plugin.json").write_text(
        json.dumps({"name": "my-plugin", "version": "1.0.0", "mcpServers": "./.mcp.json"})
    )

    grouped, _ = parse_repo_grouped(tmp_path)
    refs = flatten_grouped(grouped)

    npm_refs = [r for r in refs if r.ecosystem == "npm" and r.name == "@example/svc"]
    assert len(npm_refs) == 1, "dedup must collapse both discovery paths to one ref"
