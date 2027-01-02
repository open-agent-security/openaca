"""Plan 008 Task 6: repo-mode component inventory.

The same parsers that fire in endpoint mode also fire in repo mode via the
manifest registry, so a repo declaring `.claude/skills/`, `.claude/commands/`,
or `.claude/agents/` produces inventory components. Repo declarations are
not "via a plugin"; they're declared by the repo itself, so attribution
is None.
"""

from pathlib import Path

from tools.parsers import parse_repo_grouped

REPOS = Path(__file__).parent.parent / "fixtures" / "repos"


def _repo_refs(root: Path):
    grouped, _ = parse_repo_grouped(root)
    return [ref for _, group in grouped for ref in group]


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
