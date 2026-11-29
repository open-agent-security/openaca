"""File types and walk depth for Cursor commands and subagents.

The resolvers and the repo manifest registry read these values.
One copy stops a scan from counting a file a resolver drops.
Scope order stays in each resolver.
Commands resolve last-wins and subagents resolve first-wins.
One shared order would invert a winner.
"""

from __future__ import annotations

# docs/specs/cursor-agent-kind.md "Where each surface loads from".
# Commands accept `.md` and `.txt`. Subagents accept `.md`, `.mdc`, and
# `.markdown`. The two sets are opposites.
COMMAND_EXTENSIONS = (".md", ".txt")
SUBAGENT_EXTENSIONS = (".md", ".mdc", ".markdown")

# A file directly under the commands or agents directory is depth 1.
# The walk allows 9 directories under that root. A 10th directory is out.
MAX_TRAVERSAL_DEPTH = 10
