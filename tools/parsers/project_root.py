"""Walk from a directory up to a project-root marker.

Devin stops at `.git` or `.jj`. OpenCode stops at `.git`. Both walks share
one stop rule: with no marker before the filesystem root, the named
directory is the only layer.
"""

from __future__ import annotations

from pathlib import Path


def layers_until_marker(start: Path, markers: tuple[str, ...]) -> list[Path]:
    """`start` and each ancestor, nearest first, through the first marker.

    The walk uses the resolved path, so a relative `start` still reaches a
    marker above the working directory. A marker may be a directory or a
    file. With no marker before the filesystem root, the result is only the
    resolved start.
    """
    start = start.resolve()
    chain: list[Path] = []
    current = start
    while True:
        chain.append(current)
        if any((current / marker).exists() for marker in markers):
            return chain
        if current.parent == current:
            return [start]
        current = current.parent
