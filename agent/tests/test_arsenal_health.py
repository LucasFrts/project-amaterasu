"""The gate decides abort-vs-continue and nothing else. probe_fn is injected,
so no docker and no network are involved here."""
from amaterasu.agent.arsenal_health import (GateResult, disabled_tools,
                                            preflight_arsenal)
from amaterasu.arsenal.health import HealthReport, Verdict

NUCLEI = {"name": "nuclei", "invoke": "nuclei -u {target}",
          "health": {"net_class": "proxied", "degrade_policy": "block",
                     "required_for": ["fingerprint"],
                     "canary": {"net": "local", "cmd": "nuclei -u http://127.0.0.1:9901",
                                "expect": {"min_bytes": 1}}}}
GAU = {"name": "gau", "invoke": "gau {target}",
       "health": {"net_class": "third-party-passive", "degrade_policy": "block",
                  "required_for": ["recon"],
                  "canary": {"net": "tier", "cmd": "gau example.com",
                             "expect": {"min_bytes": 50}}}}
REGISTRY = [NUCLEI, GAU]


def _report(*verdicts):
    return lambda tools, egress: HealthReport(tuple(verdicts))


def test_a_healthy_probe_opens_the_gate():
    gate = preflight_arsenal(["recon"], "proxy", registry=REGISTRY,
                             probe_fn=_report(Verdict("gau", True)))
    assert isinstance(gate, GateResult)
    assert gate.ok is True and gate.blocked == ()
    assert disabled_tools(gate) == set()


def test_a_degraded_required_tool_closes_the_gate():
    gate = preflight_arsenal(
        ["recon"], "proxy", registry=REGISTRY,
        probe_fn=_report(Verdict("gau", False, "empty_output", "0 bytes < 50")))
    assert gate.ok is False
    assert [v.tool for v in gate.blocked] == ["gau"]
    text = "\n".join(gate.lines)
    assert "gau" in text and "empty_output" in text
    assert "--allow-degraded" in text          # tells the operator the way past


def test_a_degraded_tool_outside_the_requested_phases_does_not_abort():
    # nuclei is fingerprint-only; a recon-only run must not be blocked by it.
    gate = preflight_arsenal(
        ["recon"], "proxy", registry=REGISTRY,
        probe_fn=_report(Verdict("gau", True),
                         Verdict("nuclei", False, "impossible_speed", "10393ms")))
    assert gate.ok is True
    assert gate.blocked == ()
    # ...but it is still disabled, so the run never retries it 90 times.
    assert disabled_tools(gate) == {"nuclei"}


def test_allow_degraded_continues_and_pre_disables_the_dead_tools():
    gate = preflight_arsenal(
        ["recon"], "proxy", registry=REGISTRY, allow_degraded=True,
        probe_fn=_report(Verdict("gau", False, "empty_output", "0 bytes")))
    assert gate.ok is True
    assert [v.tool for v in gate.blocked] == ["gau"]      # still reported
    assert disabled_tools(gate) == {"gau"}                # and disabled from t=0
    assert "continuing anyway" in "\n".join(gate.lines)


def test_a_probe_that_raises_becomes_a_closed_gate_not_a_crash():
    def boom(tools, egress):
        raise OSError("docker daemon gone")

    gate = preflight_arsenal(["recon"], "proxy", registry=REGISTRY, probe_fn=boom)
    assert gate.ok is False
    assert [v.reason for v in gate.blocked] == ["probe_error"]
    assert "docker daemon gone" in "\n".join(gate.lines)


def test_no_phases_means_nothing_to_block():
    gate = preflight_arsenal([], "proxy", registry=REGISTRY,
                             probe_fn=_report(Verdict("gau", False, "empty_output")))
    assert gate.ok is True
    assert disabled_tools(gate) == {"gau"}


def test_bare_egress_warning_names_the_tools():
    # Finding 2: the spec (§3 accepted-risk) requires every run on the
    # third-party-passive path to log a warning naming the tools involved.
    from amaterasu.agent.orchestrator import _bare_egress_warning
    line = _bare_egress_warning(REGISTRY)
    assert line is not None
    assert "gau" in line and "REAL IP" in line


def test_bare_egress_warning_is_none_when_nothing_rides_that_path():
    from amaterasu.agent.orchestrator import _bare_egress_warning
    assert _bare_egress_warning([NUCLEI]) is None


def test_bare_egress_warning_against_the_real_registry_names_gau_and_subfinder():
    # End-to-end wiring check: the actual arsenal/tools.yaml registry today has
    # exactly gau (block) and subfinder (warn) on the third-party-passive path.
    from amaterasu.agent.orchestrator import _bare_egress_warning
    from amaterasu.arsenal.registry import load_registry
    line = _bare_egress_warning(load_registry())
    assert line is not None
    assert "gau" in line and "subfinder" in line
