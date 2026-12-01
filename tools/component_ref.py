"""Normalized representation of a detected agent component."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from tools.identity import (
    canonical_component_identity,
    canonical_ecosystem,
    encode_purl_name,
    is_package_source_ref,
    nonempty_str,
    safe_pinned_mcp_install_source,
    unpinned_mcp_package,
)
from tools.identity import (
    purl_type_for_ecosystem as _purl_type_for_ecosystem,
)

__all__ = [
    "ComponentRef",
    "bom_ref_for",
    "declared_by_for",
    "canonical_component_identity",
    "canonical_ecosystem",
    "component_name_for",
    "component_path_entries",
    "component_path_leaf_name",
    "component_type_for",
    "encode_purl_name",
    "is_package_source_ref",
    "safe_pinned_mcp_install_source",
    "unpinned_mcp_package",
]


@dataclass(frozen=True)
class ComponentRef:
    """A single component installation discovered in a repository.

    Parsers record source and display facts here. Graph finalization assigns an
    optional source-stable ``component_identity``; ``bom_ref`` is stamped in
    ``extra`` when refs are read back from the graph.
    """

    ecosystem: Optional[str] = None
    name: Optional[str] = None
    version: Optional[str] = None
    source_manifest: str = ""
    source_locator: str = ""
    component_identity: Optional[str] = None
    extra: dict[str, Any] = field(default_factory=dict)
    # Composition classification, set by the repo walker post-parse:
    #   "agent-component"     — first-class agent surface (plugins, MCP
    #                           servers, skills, commands, agents, hooks,
    #                           settings)
    #   "agent-dependency"    — software dep co-located with a plugin
    #                           manifest (.claude-plugin/plugin.json sibling)
    #   "software-dependency" — software dep with no plugin co-location;
    #                           suppressed from output in V0 (out of scope
    #                           for agent-composition analysis)
    # Endpoint refs are always agent-component or agent-dependency; the
    # filter at scan-time drops software-dependency refs before matching,
    # federation, and rendering.
    scope: str = "agent-component"

    @property
    def purl(self) -> Optional[str]:
        if not (self.ecosystem and self.name):
            return None
        purl_eco = _purl_type_for_ecosystem(self.ecosystem)
        if not purl_eco:
            return None
        encoded = encode_purl_name(self.name)
        if self.version:
            return f"pkg:{purl_eco}/{encoded}@{self.version}"
        return f"pkg:{purl_eco}/{encoded}"


def bom_ref_for(ref: ComponentRef) -> str | None:
    return nonempty_str((ref.extra or {}).get("bom_ref"))


def declared_by_for(ref: ComponentRef) -> dict[str, Any] | None:
    declared_by = (ref.extra or {}).get("declared_by")
    if isinstance(declared_by, dict):
        return dict(declared_by)
    if ref.source_manifest:
        return {"kind": "manifest", "path": ref.source_manifest}
    return None


def component_path_entries(ref: ComponentRef) -> list[dict[str, str]] | None:
    """The ``component_path`` entries whose type and name are both strings.

    An empty string is a name. A missing path, a non-dict entry, or a
    non-string type or name is skipped. ``None`` means no entry survived,
    so callers can apply their own fallback.
    """
    component_path = (ref.extra or {}).get("component_path")
    if not isinstance(component_path, list):
        return None
    out: list[dict[str, str]] = []
    for item in component_path:
        if not isinstance(item, dict):
            continue
        typ = item.get("type")
        name = item.get("name")
        if isinstance(typ, str) and isinstance(name, str):
            out.append({"type": typ, "name": name})
    return out or None


def component_path_leaf_name(ref: ComponentRef) -> str | None:
    """The name on the last ``component_path`` entry, when that name is a string.

    An empty string is a name. A missing path, a non-dict entry, or a
    non-string name is ``None``, so callers can apply their own fallback.
    """
    component_path = (ref.extra or {}).get("component_path")
    if isinstance(component_path, list) and component_path:
        last = component_path[-1]
        if isinstance(last, dict):
            name = last.get("name")
            if isinstance(name, str):
                return name
    return None


def component_type_for(ref: ComponentRef) -> str:
    """``extra["component_type"]`` when that value is a non-empty string.

    Any other value yields ``component``.
    """
    return nonempty_str((ref.extra or {}).get("component_type")) or "component"


def component_name_for(ref: ComponentRef) -> str:
    leaf = component_path_leaf_name(ref)
    if leaf is not None:
        return leaf
    if ref.name:
        return ref.name
    if ref.component_identity:
        return ref.component_identity
    return "<unidentified>"
