"""Each shipped posture rule has a user-facing page and a README row."""

from pathlib import Path

from tools.posture import KNOWN_RULE_IDS

DOCS = Path(__file__).resolve().parent.parent / "docs" / "posture"


def test_each_known_posture_rule_has_a_docs_page_and_readme_row():
    readme = (DOCS / "README.md").read_text(encoding="utf-8")
    missing_pages = []
    missing_rows = []
    for rule_id in sorted(KNOWN_RULE_IDS):
        page = DOCS / f"{rule_id}.md"
        if not page.is_file():
            missing_pages.append(rule_id)
        if f"]({rule_id}.md)" not in readme:
            missing_rows.append(rule_id)
    assert missing_pages == []
    assert missing_rows == []
