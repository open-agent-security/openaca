"""Compile a policy document into one endpoint's host-managed settings artifact.

Below the command layer, so `openaca.core` can publish `compile_endpoint_policy`
and `render_policy_report` without the facade importing `tools/policy_cli.py`
(and transitively `tools/bom_cli.py`). `openaca policy compile` imports the same
two names from here and behaves identically.

This module raises no `click` exception. Every input and evaluation failure it
raises deliberately is a `PolicyValidationError` or a `PolicyEvaluationError`;
the command translates both into a `click.ClickException`, which exits 1 and
prints `Error: <message>`, exactly as it did when these bodies lived there.

The one failure those two do not cover is the artifact write: `_write_artifact`
translates none of `mkdir` / the temp write / `Path.replace`'s `OSError`s, so an
unwritable `--output` directory escapes uncaught. That is deliberate — wrapping
it in a domain error the command catches would turn today's traceback into
`Error: ...` with exit code 1, a command-line behaviour change.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tools.agent_kinds import (
    AgentInstance,
    DiscoveryContext,
    build_agent_graph,
    discover_agents,
    kind_for,
)
from tools.agent_kinds import opencode as opencode_kind
from tools.agent_kinds.cursor import resolve_config_root as resolve_cursor_root
from tools.agent_kinds.devin_cli import resolve_config_root as resolve_devin_root
from tools.agent_kinds.pi import resolve_config_root as resolve_pi_root
from tools.atomic_write import write_new_temp_file
from tools.component_ref import ComponentRef
from tools.graph import Graph, WarningLog
from tools.graph_build_pi import project_trust_is_undecided
from tools.matcher import match
from tools.osv_federation import is_queryable
from tools.parsers import settings_layers
from tools.policy import (
    Decision,
    EndpointComponent,
    Policy,
    PolicyEvaluationError,
    PolicyValidationError,
    apply_risk_gates,
    canonical_json,
)
from tools.policy_claude import compile_policy
from tools.posture import run_posture_rules
from tools.scan import (
    _agent_scan_prep,
    _filter_agent_scope_refs,
    _load_osv_with_overlays,
    _refs_from_graph,
)

__all__ = [
    "POLICY_EVIDENCE_AGENT_KINDS",
    "PolicyEvidence",
    "collect_policy_evidence",
    "compile_endpoint_policy",
    "render_policy_report",
]

_OPENACA_FILENAME = "50-openaca-policy.json"

#: The agent kinds `collect_policy_evidence` accepts. A consumer reads this
#: instead of probing the collector with a kind it may reject.
POLICY_EVIDENCE_AGENT_KINDS = frozenset(
    {"claude-code", "codex", "cursor", "devin", "opencode", "pi"}
)


@dataclass(frozen=True)
class PolicyEvidence:
    """Owned domain inputs from one endpoint collection, before host rendering.

    Collections are detached tuples. Nested domain objects belong to this
    result and must not be mutated by consumers. A missing vulnerability
    coverage result means that gate was not requested; an empty tuple means
    collection succeeded and every component had supported lookup coordinates.
    """

    components: tuple[EndpointComponent, ...]
    advisory_matches: tuple[tuple[ComponentRef, str], ...]
    advisories: tuple[dict[str, Any], ...]
    posture_matches: tuple[tuple[ComponentRef, str], ...]
    unmapped_posture: tuple[str, ...]
    vulnerability_unavailable: tuple[ComponentRef, ...] | None
    inventory_gaps: tuple[str, ...] = ()


def collect_policy_evidence(
    policy: Policy,
    *,
    target: Path | None = None,
    project: Path | None,
    agent_kind: str = "claude-code",
    allow_partial_inventory: bool = False,
) -> PolicyEvidence:
    """Collect the compiler's inputs without rendering or writing settings.

    Incomplete inventory raises unless the caller requests partial inventory.
    Partial results retain inventory gaps and the readable components.
    Advisory collection errors still raise. Missing advisory coordinates do
    not establish vulnerability coverage.
    """
    if agent_kind not in POLICY_EVIDENCE_AGENT_KINDS:
        raise PolicyEvaluationError(f"unsupported policy evidence agent kind: {agent_kind}")
    # Cursor's root is always `<home>/.cursor` (ADR-0054), Devin's and OpenCode's
    # are their XDG roots (ADR-0071, ADR-0083) and Pi's is its agent directory
    # (ADR-0081). Discovery ignores another root, so refuse it rather than
    # return the wrong endpoint's evidence.
    fixed_root = {
        "cursor": resolve_cursor_root,
        "devin": resolve_devin_root,
        "opencode": opencode_kind.resolve_config_root,
        "pi": resolve_pi_root,
    }.get(agent_kind)
    if fixed_root is not None and target is not None and target.resolve() != fixed_root().resolve():
        raise PolicyEvaluationError(
            f"{agent_kind} policy evidence has no relocatable configuration root"
        )
    components, advisory_matches, advisories, posture_matches, unmapped_posture, gaps = (
        _evaluate_endpoint(
            policy,
            target,
            project,
            agent_kind=agent_kind,
            allow_partial_inventory=allow_partial_inventory,
        )
    )
    return PolicyEvidence(
        components=tuple(components),
        advisory_matches=tuple(advisory_matches),
        advisories=tuple(advisories),
        posture_matches=tuple(posture_matches),
        unmapped_posture=tuple(unmapped_posture),
        inventory_gaps=tuple(gaps),
        vulnerability_unavailable=(
            tuple(component.ref for component in components if not is_queryable(component.ref))
            if policy.risk_gates.vulnerabilities is not None
            else None
        ),
    )


def compile_endpoint_policy(
    policy: Policy,
    *,
    target: Path,
    project: Path | None,
    output: Path | None,
    managed_settings_dir: Path | None,
    dry_run: bool,
) -> dict[str, Any]:
    """Evaluate one endpoint and atomically write its policy artifact when requested."""
    if output is None and not dry_run:
        # A `PolicyValidationError` rather than a `click.UsageError`: the
        # argument combination is invalid before anything is evaluated, and a
        # module below the command layer must not raise the command layer's
        # exception type. The command keeps its own identical check ahead of
        # the call, so a CLI user still gets the usage error and exit code 2.
        raise PolicyValidationError("--output is required unless --dry-run is set")
    evidence = collect_policy_evidence(policy, target=target, project=project)
    components = list(evidence.components)
    decisions = apply_risk_gates(
        policy,
        components,
        advisories=list(evidence.advisories),
        advisory_matches=list(evidence.advisory_matches),
        posture_matches=list(evidence.posture_matches),
    )
    # `--host` is a `Choice(["claude"])` on the command — a gate on the input
    # rather than a key that selects anything, since the Claude compiler is
    # called unconditionally here. That is why this function takes no `host`
    # argument. The day a second host compiler lands, `--host` becomes a
    # dispatch key and this function needs the argument: without it a
    # programmatic caller silently gets Claude's format whatever it asked
    # for. Whoever adds the compiler owns that change.
    rendered = compile_policy(policy, decisions)
    directory = managed_settings_dir or settings_layers.default_managed_dir()
    collisions = _managed_key_collisions(directory, set(rendered.settings))
    if collisions:
        labels = ", ".join(f"{key} in {path}" for key, path in collisions)
        raise PolicyEvaluationError(f"managed settings key collision: {labels}")

    # Endpoint-level posture findings (no discovered component to attribute the
    # restriction to, e.g. `openaca-posture-api-endpoint-override`) cannot be
    # mapped to a `Decision` at all; per spec ("Map the result to a host-native
    # target. If no exact target exists, preserve the finding and report it as
    # not enforceable") they must still surface, not silently disappear.
    limitations = (*rendered.limitations, *evidence.unmapped_posture)
    artifact_json = json.dumps(rendered.settings, indent=2, sort_keys=True) + "\n"
    artifact_digest = hashlib.sha256(artifact_json.encode()).hexdigest()
    report = _report(
        policy,
        decisions,
        rendered.settings,
        artifact_digest,
        limitations,
        output,
        directory / "managed-settings.d" / _OPENACA_FILENAME,
        dry_run,
    )
    if policy.risk_gates.vulnerabilities is not None:
        unavailable = [
            {
                "component": _component_label(component.ref),
                "source_manifest": component.ref.source_manifest,
                "source_locator": component.ref.source_locator,
                "reason": "no supported advisory lookup coordinate",
            }
            for component in components
            if not is_queryable(component.ref)
        ]
        report["vulnerability_coverage"] = {
            "total_components": len(components),
            "queryable_components": len(components) - len(unavailable),
            "unavailable": unavailable,
        }
    if not dry_run:
        assert output is not None
        _write_artifact(output, artifact_json)
    return report


def _evaluate_endpoint(
    policy: Policy,
    target: Path | None,
    project: Path | None,
    *,
    agent_kind: str = "claude-code",
    allow_partial_inventory: bool = False,
) -> tuple[
    list[EndpointComponent],
    list[tuple[ComponentRef, str]],
    list[dict[str, Any]],
    list[tuple[ComponentRef, str]],
    list[str],
    list[str],
]:
    # Select exactly one host. The native settings compiler keeps the Claude default.
    agents = discover_agents(
        DiscoveryContext(
            source="installed",
            config_dir=target,
            project_root=project,
            kind_id=agent_kind,
        )
    )
    if not agents:
        raise PolicyEvaluationError(f"no installed agent found at {target}")

    components: list[EndpointComponent] = []
    findings: list[tuple[ComponentRef, str]] = []
    posture: list[tuple[ComponentRef, str]] = []
    unmapped_posture: list[str] = []
    refs_by_agent: list[tuple[AgentInstance, Graph, list[ComponentRef]]] = []
    # Codex, Pi and OpenCode separate a note from a gap, so only a gap fails
    # strict collection (ADR-0086).
    graph_warnings: list[str] = (
        WarningLog() if agent_kind in _NOTE_KINDS or allow_partial_inventory else []
    )
    withheld: list[str] = []
    for agent in agents:
        graph = build_agent_graph(agent, warnings=graph_warnings)
        refs = _filter_agent_scope_refs(_refs_from_graph(graph))
        if agent_kind == "opencode":
            refs, substituted = _withhold_substituted_servers(refs)
            withheld.extend(substituted)
        components.extend(EndpointComponent(ref, graph) for ref in refs)
        refs_by_agent.append((agent, graph, refs))
        if agent_kind == "pi":
            user_entries = _pi_user_entries_an_undecided_project_replaces(agent, refs)
            if user_entries is not None:
                user_agent, user_graph, user_refs = user_entries
                components.extend(EndpointComponent(ref, user_graph) for ref in user_refs)
                refs_by_agent.append((user_agent, user_graph, user_refs))
    gaps = list(graph_warnings.gaps if isinstance(graph_warnings, WarningLog) else graph_warnings)
    gaps.extend(withheld)
    if agent_kind == "opencode":
        # OpenCode merges these last; they can change any server (ADR-0086).
        gaps.extend(
            f"{path}: OpenCode managed preferences are not read, and they can change any MCP server"
            for path in opencode_kind.managed_preferences_files()
        )
    if agent_kind == "devin":
        # A store plugin the composer left presence-only has its MCP servers,
        # skills and hooks absent from these components (ADR-0079, ADR-0080).
        gaps.extend(
            f"{c.ref.source_manifest}: {c.ref.source_locator}: contents of Devin plugin "
            f"{c.ref.name} are not inventoried"
            for c in components
            if c.ref.extra.get("component_type") == "plugin"
            and c.ref.extra.get("contents_inventoried") is False
        )
    if gaps and not allow_partial_inventory:
        # A dropped or malformed inventory entry means `components` is an
        # incomplete endpoint inventory: admission and risk gates would be
        # evaluated as if the missing component didn't exist, silently
        # implying a complete policy artifact (spec: compilation fails and
        # does not replace a previous artifact when evaluation is incomplete).
        raise PolicyEvaluationError("; ".join(gaps))

    advisories: list[dict[str, Any]] = []
    if policy.risk_gates.vulnerabilities is not None:
        all_refs = [ref for _agent, _graph, refs in refs_by_agent for ref in refs]
        advisories, warnings, _overlay_count, _aliases = _load_osv_with_overlays(all_refs)
        if warnings:
            raise PolicyEvaluationError("; ".join(warnings))
        for agent, graph, refs in refs_by_agent:
            for finding in match(
                refs, advisories, graph=graph, agent_kind=agent.kind_id, agent_id=agent.agent_id
            ):
                findings.append((finding.component, finding.advisory_id))

    if policy.risk_gates.posture_rule_ids:
        for agent, _graph, refs in refs_by_agent:
            prep = _agent_scan_prep(
                agent,
                kind_for(agent.kind_id),
                refs,
                repo_parse_cache={},
            )
            findings_by_ref = {
                str(ref.extra["bom_ref"]): ref
                for ref in refs
                if isinstance(ref.extra.get("bom_ref"), str)
            }
            for finding in run_posture_rules(
                refs,
                prep.manifests,
                prep.settings_manifests,
                extra_manifests=prep.extra_manifests,
                allowed_rules=kind_for(agent.kind_id).posture_rules,
                agent_kind=agent.kind_id,
                agent_id=agent.agent_id,
                config_dir=agent.config_root,
                project_root=agent.project_root,
            ):
                if finding.rule_id not in policy.risk_gates.posture_rule_ids:
                    continue
                if finding.bom_ref and finding.bom_ref in findings_by_ref:
                    posture.append((findings_by_ref[finding.bom_ref], finding.rule_id))
                else:
                    unmapped_posture.append(
                        f"{finding.component_label}: posture {finding.rule_id} is not "
                        "enforceable (no discovered component target)"
                    )
    return components, findings, advisories, posture, unmapped_posture, gaps


_NOTE_KINDS = frozenset({"codex", "opencode", "pi"})
_OPENCODE_SUBSTITUTIONS = ("{env:", "{file:")


def _withhold_substituted_servers(
    refs: list[ComponentRef],
) -> tuple[list[ComponentRef], list[str]]:
    """OpenCode replaces `{env:}` and `{file:}` before it parses a file, so a
    server whose command or URL holds one runs something the scan cannot know.
    It is no subject, and it is a gap (ADR-0087). A token in `type` or
    `enabled` already fails the kind's parser, which records the file as a gap.
    A token in `headers` or `environment` leaves the server a subject."""
    kept: list[ComponentRef] = []
    gaps: list[str] = []
    for ref in refs:
        launch = (ref.extra.get("install_source"), ref.extra.get("url"))
        if ref.extra.get("component_type") == "mcp_server" and any(
            isinstance(value, str) and any(token in value for token in _OPENCODE_SUBSTITUTIONS)
            for value in launch
        ):
            alias = ref.extra["component_path"][-1]["name"]
            gaps.append(
                f"{ref.source_manifest}: {ref.source_locator}: MCP server {alias} launches "
                "through an OpenCode substitution, so its command or URL is not known"
            )
            continue
        kept.append(ref)
    return kept, gaps


def _pi_user_entries_an_undecided_project_replaces(
    agent: AgentInstance, refs: list[ComponentRef]
) -> tuple[AgentInstance, Graph, list[ComponentRef]] | None:
    """The user `mcp.json` entries that a project entry replaces, when Pi asks
    about the project's trust. A run without a terminal skips the project and
    uses these entries, so the evidence keeps both (ADR-0086)."""
    if agent.project_root is None or agent.config_root is None:
        return None
    if not project_trust_is_undecided(Path(agent.config_root), Path(agent.project_root)):
        return None
    project_file = str(Path(agent.project_root).resolve() / ".pi" / "mcp.json")
    replaced = {
        ref.extra["component_path"][-1]["name"]
        for ref in refs
        if ref.extra.get("component_type") == "mcp_server" and ref.source_manifest == project_file
    }
    if not replaced:
        return None
    user_agent = replace(agent, project_root=None)
    # The user layer alone: its notes and gaps repeat the full build's.
    user_graph = build_agent_graph(user_agent, warnings=WarningLog())
    user_refs = [
        ref
        for ref in _filter_agent_scope_refs(_refs_from_graph(user_graph))
        if ref.extra.get("component_type") == "mcp_server"
        and ref.extra["component_path"][-1]["name"] in replaced
    ]
    return (user_agent, user_graph, user_refs) if user_refs else None


def _managed_key_collisions(directory: Path, generated_keys: set[str]) -> list[tuple[str, Path]]:
    try:
        directory.stat()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise PolicyEvaluationError(
            f"cannot read managed settings directory {directory}: {exc}"
        ) from exc
    if not directory.is_dir():
        raise PolicyEvaluationError(f"managed settings path is not a directory: {directory}")
    files = [directory / "managed-settings.json"]
    dropins = directory / "managed-settings.d"
    try:
        dropins.stat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise PolicyEvaluationError(
            f"cannot read managed settings drop-in path {dropins}: {exc}"
        ) from exc
    else:
        if not dropins.is_dir():
            raise PolicyEvaluationError(
                f"managed settings drop-in path is not a directory: {dropins}"
            )
        try:
            files.extend(
                sorted(path for path in dropins.glob("*.json") if path.name != _OPENACA_FILENAME)
            )
        except OSError as exc:
            raise PolicyEvaluationError(
                f"cannot read managed settings drop-in path {dropins}: {exc}"
            ) from exc
    collisions: list[tuple[str, Path]] = []
    for path in files:
        if not path.exists():
            continue
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PolicyEvaluationError(f"cannot read managed settings file {path}: {exc}") from exc
        if not isinstance(value, dict):
            raise PolicyEvaluationError(f"managed settings file {path} must contain a JSON object")
        collisions.extend((key, path) for key in generated_keys & set(value))
    return sorted(collisions, key=lambda item: (str(item[1]), item[0]))


def _write_artifact(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = write_new_temp_file(path.parent, content)
    temp_path.replace(path)


def _report(
    policy: Policy,
    decisions: list[Decision],
    settings: dict,
    artifact_digest: str,
    limitations: tuple[str, ...],
    output: Path | None,
    intended_path: Path,
    dry_run: bool,
) -> dict[str, Any]:
    return {
        "host": "claude",
        "policy_digest": hashlib.sha256(canonical_json(policy).encode()).hexdigest(),
        "scan_time": datetime.now(UTC).isoformat(),
        "artifact": {
            "digest": artifact_digest,
            "intended_path": str(intended_path),
            "output": str(output) if output is not None else None,
            "written": not dry_run,
        },
        "expected_policy": settings,
        "observed_status": "not_verified",
        "decisions": [
            {
                "category": decision.category,
                "component": _component_label(decision.ref),
                "source_manifest": decision.ref.source_manifest,
                "source_locator": decision.ref.source_locator,
                "result": (
                    "blocked"
                    if decision.blocked
                    else "not_applicable"
                    if decision.category == "other"
                    else "allowed"
                ),
                "reasons": list(decision.reasons),
                "rule_paths": list(decision.rule_paths),
            }
            for decision in decisions
        ],
        "limitations": list(limitations),
    }


def render_policy_report(report: dict[str, Any], output_format: str) -> str:
    """The report as `openaca policy compile` prints it, newline for newline.

    Pure, where `emit_policy_report` prints: a library that writes to stdout is
    a library a caller cannot compose. The `click.echo` of this result stays in
    the command.
    """
    if output_format == "json":
        return json.dumps(report, sort_keys=True)
    lines = [
        "Expected Claude policy:",
        json.dumps(report["expected_policy"], indent=2, sort_keys=True),
        f"\nComponents: {len(report['decisions'])}",
    ]
    lines.extend(
        f"  {decision['result']}: {decision['component']} ({'; '.join(decision['reasons'])})"
        for decision in report["decisions"]
    )
    lines.extend(f"  not enforceable: {limitation}" for limitation in report["limitations"])
    coverage = report.get("vulnerability_coverage")
    if coverage is not None:
        lines.append(
            f"\nVulnerability lookup coverage: {coverage['queryable_components']}/"
            f"{coverage['total_components']} components queryable"
        )
        lines.extend(
            f"  vulnerability coverage unavailable: {gap['component']} "
            f"[{gap['source_manifest']}: {gap['source_locator']}] ({gap['reason']})"
            for gap in coverage["unavailable"]
        )
    return "\n".join(lines)


def _component_label(ref: ComponentRef) -> str:
    return ref.component_identity or ref.purl or ref.name or "<unidentified>"
