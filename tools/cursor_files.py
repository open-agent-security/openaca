"""File types and the directory walk for Cursor commands and subagents.

The resolvers and the repo manifest registry read these values.
Both resolvers call `iter_files`.
One copy stops a scan from counting a file a resolver drops.
Scope order stays in each resolver.
Commands resolve last-wins and subagents resolve first-wins.
One shared order would invert a winner.
"""

from __future__ import annotations

from pathlib import Path

# docs/specs/cursor-agent-kind.md "Where each surface loads from".
# Commands accept `.md` and `.txt`. Subagents accept `.md`, `.mdc`, and
# `.markdown`. The two sets are opposites.
COMMAND_EXTENSIONS = (".md", ".txt")
SUBAGENT_EXTENSIONS = (".md", ".mdc", ".markdown")

# A file directly under the commands or agents directory is depth 1.
# The walk allows 9 directories under that root. A 10th directory is out.
MAX_TRAVERSAL_DEPTH = 10


def iter_files(root: Path, extensions: tuple[str, ...]) -> list[tuple[str, Path]]:
    """List files under `root` that a resolver loads.

    Each item is the relative path, with forward slashes, and the file.
    Omit a file deeper than `MAX_TRAVERSAL_DEPTH`.
    Omit a symlink that resolves outside `root`.
    Return no files when `root` does not resolve.
    """
    try:
        root_resolved = root.resolve()
    except (OSError, RuntimeError):
        return []
    out: list[tuple[str, Path]] = []
    for child in sorted(root.rglob("*")):
        if not child.is_file() or child.suffix not in extensions:
            continue
        relative_path = child.relative_to(root)
        if len(relative_path.parts) > MAX_TRAVERSAL_DEPTH:
            continue
        try:
            child_resolved = child.resolve()
        except (OSError, RuntimeError):
            continue
        if not child_resolved.is_relative_to(root_resolved):
            continue
        out.append((relative_path.as_posix(), child))
    return out
