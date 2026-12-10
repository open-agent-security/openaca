import hashlib
import json
from pathlib import Path

import pytest

from tools import policy_compile
from tools.component_ref import ComponentRef
from tools.policy import EndpointComponent, PolicyEvaluationError, evaluate_admission, parse


def _policy(*, vulnerabilities: bool = False):
    document = {
        "version": 1,
        "admission": {name: {"default": "allowed"} for name in ("mcps", "plugins", "skills")},
    }
    if vulnerabilities:
        document["risk_gates"] = {"vulnerabilities": {"severity_at_least": "high"}}
    return parse(document)


def test_collection_returns_domain_inputs_without_compiling_host_settings(monkeypatch):
    ref = ComponentRef(name="deploy", extra={"type": "skill"})
    components = [EndpointComponent(ref)]
    findings = [(ref, "CVE-2026-1234")]
    advisory = {"id": "CVE-2026-1234"}
    seen = []

    def collect(policy, target, project, *, agent_kind, allow_partial_inventory):
        seen.append((policy, target, project, allow_partial_inventory))
        return components, findings, [advisory], [(ref, "rule")], ["unmapped"], []

    def no_render(*args, **kwargs):
        pytest.fail("evidence collection must not compile host settings")

    monkeypatch.setattr(policy_compile, "_evaluate_endpoint", collect)
    monkeypatch.setattr(policy_compile, "compile_policy", no_render)
    policy = _policy()
    result = policy_compile.collect_policy_evidence(
        policy, target=Path("/config"), project=Path("/project")
    )
    assert seen == [(policy, Path("/config"), Path("/project"), False)]
    assert result.components == tuple(components)
    assert result.advisory_matches == tuple(findings)
    assert result.advisories == (advisory,)
    assert result.posture_matches == ((ref, "rule"),)
    assert result.unmapped_posture == ("unmapped",)
    assert result.vulnerability_unavailable is None
    assert result.inventory_gaps == ()
    components.clear()
    findings.clear()
    assert len(result.components) == len(result.advisory_matches) == 1


def test_unqueryable_coordinates_are_not_a_clean_vulnerability_result(monkeypatch):
    queryable = ComponentRef(ecosystem="PyPI", name="example", version="1.0")
    unavailable = ComponentRef(name="local-skill")
    monkeypatch.setattr(
        policy_compile,
        "_evaluate_endpoint",
        lambda *args, **kwargs: (
            [EndpointComponent(queryable), EndpointComponent(unavailable)],
            [],
            [],
            [],
            [],
            [],
        ),
    )
    result = policy_compile.collect_policy_evidence(
        _policy(vulnerabilities=True), target=Path("/config"), project=None
    )
    assert result.vulnerability_unavailable == (unavailable,)


def test_failed_collection_propagates_instead_of_returning_empty_clean_evidence(monkeypatch):
    def fail(*args, **kwargs):
        raise PolicyEvaluationError("incomplete inventory")

    monkeypatch.setattr(policy_compile, "_evaluate_endpoint", fail)
    with pytest.raises(PolicyEvaluationError, match="incomplete inventory"):
        policy_compile.collect_policy_evidence(_policy(), target=Path("/config"), project=None)


def test_default_root_collection_does_not_force_an_explicit_configuration_directory(monkeypatch):
    seen = []

    def collect(policy, target, project, *, agent_kind, allow_partial_inventory):
        seen.append((target, project))
        return [], [], [], [], [], []

    monkeypatch.setattr(policy_compile, "_evaluate_endpoint", collect)
    policy_compile.collect_policy_evidence(_policy(), project=Path("/project"))
    assert seen == [(None, Path("/project"))]


def test_unknown_agent_kind_fails_before_discovery(monkeypatch):
    def discover(*args):
        pytest.fail("unsupported kind must not discover another host")

    monkeypatch.setattr(policy_compile, "discover_agents", discover)
    with pytest.raises(PolicyEvaluationError, match="unsupported policy evidence agent kind"):
        policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="unknown")


def test_cursor_is_a_policy_evidence_kind_with_its_fixed_root(monkeypatch, tmp_path):
    seen = []

    def collect(policy, target, project, *, agent_kind, allow_partial_inventory):
        seen.append((target, agent_kind))
        return [], [], [], [], [], []

    monkeypatch.setattr(policy_compile.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(policy_compile, "_evaluate_endpoint", collect)
    policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="cursor")
    policy_compile.collect_policy_evidence(
        _policy(), target=tmp_path / ".cursor", project=None, agent_kind="cursor"
    )
    assert seen == [(None, "cursor"), (tmp_path / ".cursor", "cursor")]


def test_a_relocated_cursor_root_fails_before_discovery(monkeypatch, tmp_path):
    def discover(*args):
        pytest.fail("a relocated Cursor root must not discover the home directory's Cursor")

    monkeypatch.setattr(policy_compile.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(policy_compile, "discover_agents", discover)
    with pytest.raises(PolicyEvaluationError, match="no relocatable configuration root"):
        policy_compile.collect_policy_evidence(
            _policy(), target=tmp_path / "elsewhere", project=None, agent_kind="cursor"
        )


def _devin_home(monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    root = tmp_path / ".config/devin"
    root.mkdir(parents=True)
    return root


def test_devin_is_a_policy_evidence_kind_with_its_fixed_root(monkeypatch, tmp_path):
    seen = []

    def collect(policy, target, project, *, agent_kind, allow_partial_inventory):
        seen.append((target, agent_kind))
        return [], [], [], [], [], []

    root = _devin_home(monkeypatch, tmp_path)
    monkeypatch.setattr(policy_compile, "_evaluate_endpoint", collect)
    assert "devin" in policy_compile.POLICY_EVIDENCE_AGENT_KINDS
    policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="devin")
    policy_compile.collect_policy_evidence(_policy(), target=root, project=None, agent_kind="devin")
    assert seen == [(None, "devin"), (root, "devin")]


def test_devin_root_follows_xdg_config_home(monkeypatch, tmp_path):
    seen = []

    def collect(policy, target, project, *, agent_kind, allow_partial_inventory):
        seen.append(target)
        return [], [], [], [], [], []

    _devin_home(monkeypatch, tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(policy_compile, "_evaluate_endpoint", collect)
    policy_compile.collect_policy_evidence(
        _policy(), target=tmp_path / "xdg/devin", project=None, agent_kind="devin"
    )
    assert seen == [tmp_path / "xdg/devin"]
    with pytest.raises(PolicyEvaluationError, match="no relocatable configuration root"):
        policy_compile.collect_policy_evidence(
            _policy(), target=tmp_path / ".config/devin", project=None, agent_kind="devin"
        )


def test_a_relocated_devin_root_fails_before_discovery(monkeypatch, tmp_path):
    def discover(*args):
        pytest.fail("a relocated Devin root must not discover the home directory's Devin")

    _devin_home(monkeypatch, tmp_path)
    monkeypatch.setattr(policy_compile, "discover_agents", discover)
    with pytest.raises(PolicyEvaluationError, match="devin policy evidence has no relocatable"):
        policy_compile.collect_policy_evidence(
            _policy(), target=tmp_path / "elsewhere", project=None, agent_kind="devin"
        )


def test_a_devin_store_plugin_is_an_inventory_gap(monkeypatch, tmp_path):
    _devin_home(monkeypatch, tmp_path)
    lock = tmp_path / ".local/share/devin/cli/plugins/lock.json"
    lock.parent.mkdir(parents=True)
    lock.write_text('{"requirements": [], "resolved": [{"name": "review-tools"}], "edges": []}')
    with pytest.raises(PolicyEvaluationError, match="contents of Devin plugin review-tools"):
        policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="devin")
    evidence = policy_compile.collect_policy_evidence(
        _policy(), project=None, agent_kind="devin", allow_partial_inventory=True
    )
    assert evidence.inventory_gaps == (
        f"{lock}: $.resolved[0]: contents of Devin plugin review-tools are not inventoried",
    )
    assert [c.ref.name for c in evidence.components] == ["review-tools"]


def test_devin_without_store_plugins_has_no_inventory_gap(monkeypatch, tmp_path):
    root = _devin_home(monkeypatch, tmp_path)
    (root / "mcp_config.json").write_text('{"mcpServers": {"fixture": {"command": "fixture"}}}')
    evidence = policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="devin")
    assert evidence.inventory_gaps == ()
    assert len(evidence.components) == 1


def _devin_store_plugin(tmp_path, *, kind, identity, name="probe-plugin"):
    """One `lock.json` entry and, for an observed install kind, its cache copy
    named as Devin CLI 3000.11.234 names it."""
    lock = tmp_path / ".local/share/devin/cli/plugins/lock.json"
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:8]
    copy = lock.parent / "cache" / f"{identity.replace(':', '_')}-{digest}" / "1"
    (copy / ".devin-plugin").mkdir(parents=True)
    (copy / ".devin-plugin/plugin.json").write_text(json.dumps({"name": name}))
    (copy / ".mcp.json").write_text('{"mcpServers": {"probe": {"command": "probe"}}}')
    entry = {"name": name, "identity": identity, "resolved": {"kind": kind}, "version_dir": "1"}
    lock.write_text(json.dumps({"requirements": [], "resolved": [entry], "edges": []}))
    return lock


def test_a_devin_store_plugin_with_a_found_copy_is_inventoried(monkeypatch, tmp_path):
    _devin_home(monkeypatch, tmp_path)
    _devin_store_plugin(tmp_path, kind="accountUpload", identity="account-upload:probe")
    evidence = policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="devin")
    assert evidence.inventory_gaps == ()
    (server,) = [
        c for c in evidence.components if c.ref.extra.get("component_type") == "mcp_server"
    ]
    assert server.ref.extra["component_path"][-1]["name"] == "probe"


def test_a_devin_store_plugin_of_an_unobserved_kind_is_still_a_gap(monkeypatch, tmp_path):
    _devin_home(monkeypatch, tmp_path)
    lock = _devin_store_plugin(tmp_path, kind="registry", identity="registry:probe-plugin")
    with pytest.raises(PolicyEvaluationError, match="contents of Devin plugin probe-plugin"):
        policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="devin")
    evidence = policy_compile.collect_policy_evidence(
        _policy(), project=None, agent_kind="devin", allow_partial_inventory=True
    )
    assert evidence.inventory_gaps == (
        f"{lock}: $.resolved[0]: contents of Devin plugin probe-plugin are not inventoried",
    )
    assert [c.ref.name for c in evidence.components] == ["probe-plugin"]


# --- Pi and OpenCode (docs/specs/policy-compiler.md, ADR-0086, ADR-0087) ------


def _home(monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    for name in ("PI_CODING_AGENT_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"):
        monkeypatch.delenv(name, raising=False)


def _write_json(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _mcp_policy(blocked: list[dict]):
    return parse(
        {
            "version": 1,
            "admission": {
                "mcps": {"default": "allowed", "blocked": blocked},
                "plugins": {"default": "allowed"},
                "skills": {"default": "allowed"},
            },
        }
    )


def _servers(evidence) -> list[tuple[str, str | None, str | None]]:
    """(configured name, launch line, url) for each MCP subject, sorted."""
    return sorted(
        (
            c.ref.extra["component_path"][-1]["name"],
            c.ref.extra.get("install_source") if "url" not in c.ref.extra else None,
            c.ref.extra.get("url"),
        )
        for c in evidence.components
        if c.ref.extra.get("component_type") == "mcp_server"
    )


@pytest.mark.parametrize(("kind", "root"), [("pi", ".pi/agent"), ("opencode", ".config/opencode")])
def test_pi_and_opencode_are_policy_evidence_kinds_with_their_fixed_roots(
    monkeypatch, tmp_path, kind, root
):
    seen = []

    def collect(policy, target, project, *, agent_kind, allow_partial_inventory):
        seen.append((target, agent_kind))
        return [], [], [], [], [], []

    _home(monkeypatch, tmp_path)
    monkeypatch.setattr(policy_compile, "_evaluate_endpoint", collect)
    assert kind in policy_compile.POLICY_EVIDENCE_AGENT_KINDS
    policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind=kind)
    policy_compile.collect_policy_evidence(
        _policy(), target=tmp_path / root, project=None, agent_kind=kind
    )
    assert seen == [(None, kind), (tmp_path / root, kind)]


@pytest.mark.parametrize("kind", ["pi", "opencode"])
def test_a_relocated_pi_or_opencode_root_fails_before_discovery(monkeypatch, tmp_path, kind):
    def discover(*args):
        pytest.fail("a relocated root must not discover the home directory's agent")

    _home(monkeypatch, tmp_path)
    monkeypatch.setattr(policy_compile, "discover_agents", discover)
    with pytest.raises(PolicyEvaluationError, match=f"{kind} policy evidence has no relocatable"):
        policy_compile.collect_policy_evidence(
            _policy(), target=tmp_path / "elsewhere", project=None, agent_kind=kind
        )


def test_a_pi_root_follows_pi_coding_agent_dir(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    agent = tmp_path / "agent"
    _write_json(agent / "mcp.json", {"mcpServers": {"gh": {"command": "gh-mcp"}}})
    monkeypatch.setenv("PI_CODING_AGENT_DIR", str(agent))
    evidence = policy_compile.collect_policy_evidence(
        _policy(), target=agent, project=None, agent_kind="pi"
    )
    assert _servers(evidence) == [("gh", "gh-mcp", None)]


def _pi_project(tmp_path, *, user: dict, project: dict) -> Path:
    _write_json(tmp_path / ".pi/agent/mcp.json", {"mcpServers": user})
    work = tmp_path / "work"
    (work / ".git").mkdir(parents=True)
    _write_json(work / ".pi/mcp.json", {"mcpServers": project})
    return work


def test_a_pi_note_does_not_fail_strict_collection(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    work = _pi_project(tmp_path, user={}, project={"proj": {"command": "proj-mcp"}})
    _write_json(
        tmp_path / ".pi/agent/mcp.json", {"mcpServers": {"bad": {"command": "x", "timeout": 0}}}
    )

    evidence = policy_compile.collect_policy_evidence(_policy(), project=work, agent_kind="pi")

    assert evidence.inventory_gaps == ()
    assert _servers(evidence) == [("proj", "proj-mcp", None)]


def test_a_pi_gap_fails_strict_collection(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    path = tmp_path / ".pi/agent/mcp.json"
    path.parent.mkdir(parents=True)
    path.write_text("{not json")

    with pytest.raises(PolicyEvaluationError, match="could not parse"):
        policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="pi")
    evidence = policy_compile.collect_policy_evidence(
        _policy(), project=None, agent_kind="pi", allow_partial_inventory=True
    )
    assert len(evidence.inventory_gaps) == 1


def test_an_undecided_pi_project_keeps_both_entries_of_a_replaced_name(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    work = _pi_project(
        tmp_path,
        user={"gh": {"command": "user-gh"}, "docs": {"url": "https://docs.example.test/mcp"}},
        project={"gh": {"command": "project-gh"}, "proj": {"command": "proj-mcp"}},
    )

    evidence = policy_compile.collect_policy_evidence(_policy(), project=work, agent_kind="pi")

    assert _servers(evidence) == [
        ("docs", None, "https://docs.example.test/mcp"),
        ("gh", "project-gh", None),
        ("gh", "user-gh", None),
        ("proj", "proj-mcp", None),
    ]
    assert len({c.ref.extra["bom_ref"] for c in evidence.components}) == 4
    decisions = evaluate_admission(
        _mcp_policy([{"command": ["user-gh"]}]), list(evidence.components)
    )
    assert [d.blocked for d in decisions if d.ref.extra.get("install_source") == "user-gh"] == [
        True
    ]


@pytest.mark.parametrize(
    "decide",
    [
        lambda tmp_path, work: _write_json(
            tmp_path / ".pi/agent/trust.json", {str(work.resolve()): True}
        ),
        lambda tmp_path, work: _write_json(
            tmp_path / ".pi/agent/settings.json", {"defaultProjectTrust": "always"}
        ),
    ],
    ids=["trusted", "default-always"],
)
def test_a_trusted_pi_project_keeps_one_entry_of_a_replaced_name(monkeypatch, tmp_path, decide):
    _home(monkeypatch, tmp_path)
    work = _pi_project(
        tmp_path, user={"gh": {"command": "user-gh"}}, project={"gh": {"command": "project-gh"}}
    )
    decide(tmp_path, work)

    evidence = policy_compile.collect_policy_evidence(_policy(), project=work, agent_kind="pi")

    assert _servers(evidence) == [("gh", "project-gh", None)]


def test_a_distrusted_pi_project_keeps_the_user_entry(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    work = _pi_project(
        tmp_path, user={"gh": {"command": "user-gh"}}, project={"gh": {"command": "project-gh"}}
    )
    _write_json(tmp_path / ".pi/agent/trust.json", {str(work.resolve()): False})

    evidence = policy_compile.collect_policy_evidence(_policy(), project=work, agent_kind="pi")

    assert _servers(evidence) == [("gh", "user-gh", None)]


def _opencode(tmp_path, mcp: dict) -> Path:
    return _write_json(tmp_path / ".config/opencode/opencode.json", {"mcp": mcp})


def test_an_opencode_substitution_in_a_launch_field_withholds_the_server(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    config = _opencode(
        tmp_path,
        {
            "env-command": {"type": "local", "command": ["{env:MCP_BIN}", "serve"]},
            "file-url": {"type": "remote", "url": "https://mcp.example.test/{file:path.txt}"},
            "env-header": {
                "type": "remote",
                "url": "https://docs.example.test/mcp",
                "headers": {"Authorization": "Bearer {env:DOCS_TOKEN}"},
            },
            "env-environment": {
                "type": "local",
                "command": ["gh-mcp"],
                "environment": {"TOKEN": "{file:~/.gh-token}"},
            },
        },
    )

    with pytest.raises(PolicyEvaluationError, match="OpenCode substitution"):
        policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="opencode")
    evidence = policy_compile.collect_policy_evidence(
        _policy(), project=None, agent_kind="opencode", allow_partial_inventory=True
    )

    assert _servers(evidence) == [
        ("env-environment", "gh-mcp", None),
        ("env-header", None, "https://docs.example.test/mcp"),
    ]
    assert sorted(evidence.inventory_gaps) == [
        f"{config}: $.mcp.env-command: MCP server env-command launches through an "
        "OpenCode substitution, so its command or URL is not known",
        f"{config}: $.mcp.file-url: MCP server file-url launches through an "
        "OpenCode substitution, so its command or URL is not known",
    ]


def test_an_opencode_disabled_server_is_a_subject(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    _opencode(
        tmp_path,
        {"docs": {"type": "remote", "url": "https://docs.example.test/mcp", "enabled": False}},
    )

    evidence = policy_compile.collect_policy_evidence(
        _policy(), project=None, agent_kind="opencode"
    )

    (server,) = evidence.components
    assert server.ref.extra["enabled"] is False
    (decision,) = evaluate_admission(
        _mcp_policy([{"url": "https://docs.example.test/mcp"}]), list(evidence.components)
    )
    assert decision.blocked


def test_an_opencode_managed_preferences_file_is_a_gap(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    _opencode(tmp_path, {})
    plist = tmp_path / "ai.opencode.managed.plist"
    plist.write_text("<plist/>")
    monkeypatch.setattr(policy_compile.opencode_kind, "managed_preferences_files", lambda: (plist,))

    with pytest.raises(PolicyEvaluationError, match="managed preferences"):
        policy_compile.collect_policy_evidence(_policy(), project=None, agent_kind="opencode")
    evidence = policy_compile.collect_policy_evidence(
        _policy(), project=None, agent_kind="opencode", allow_partial_inventory=True
    )
    assert evidence.inventory_gaps == (
        f"{plist}: OpenCode managed preferences are not read, and they can change any MCP server",
    )
