"""claude_desktop_config.json shares the mcp.json shape — registry test only.

The content parser (`mcp_json.parse`) is unit-tested in test_mcp_json.py;
here we only verify that the new filename is registered and exercised by
parse_repo_grouped against a fixture file with the canonical name.
"""

from pathlib import Path

from tools.parsers import parse_repo_grouped

REPOS = Path(__file__).parent.parent / "fixtures" / "repos"


def _repo_refs(root: Path):
    grouped, _ = parse_repo_grouped(root)
    return [ref for _, group in grouped for ref in group]


def test_parse_repo_picks_up_claude_desktop_config():
    refs = _repo_refs(REPOS / "sample-claude-desktop")
    purls = {r.purl for r in refs if r.purl}
    assert "pkg:npm/%40cyanheads/git-mcp-server@1.1.0" in purls
    assert "pkg:pypi/weather-mcp@0.5.0" in purls


def test_parse_repo_records_source_manifest_filename():
    refs = _repo_refs(REPOS / "sample-claude-desktop")
    sources = {r.source_manifest for r in refs}
    assert any(s.endswith("claude_desktop_config.json") for s in sources)
