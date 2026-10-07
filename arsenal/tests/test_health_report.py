"""required_tools decides WHAT can abort a run; HealthReport decides what the
operator reads when it does."""
from amaterasu.arsenal.health import (HealthReport, Verdict, bare_egress_tools,
                                      fix_hint, required_tools)

NUCLEI = {"name": "nuclei", "invoke": "nuclei -u {target}",
          "health": {"degrade_policy": "block",
                     "required_for": ["fingerprint", "triage"]}}
GAU = {"name": "gau", "invoke": "gau {target}",
       "health": {"degrade_policy": "block", "required_for": ["recon"]}}
DORK = {"name": "google-dork", "invoke": "python3 /x/google_dork.py {target}",
        "health": {"degrade_policy": "warn", "required_for": ["recon"]}}
ARJUN = {"name": "arjun", "invoke": "arjun -u {target}"}
TOOLS = [NUCLEI, GAU, DORK, ARJUN]


def test_only_block_policy_tools_in_the_requested_phases_are_required():
    assert required_tools(TOOLS, ["recon"]) == {"gau"}
    assert required_tools(TOOLS, ["fingerprint"]) == {"nuclei"}
    assert required_tools(TOOLS, ["recon", "triage"]) == {"gau", "nuclei"}


def test_warn_policy_never_required():
    assert "google-dork" not in required_tools(TOOLS, ["recon"])


def test_tool_without_a_health_block_is_never_required():
    # Deliberate deviation from the spec's stage-table fallback: a tool with no
    # contract has nothing checkable, so it can never block. doctor()'s `which`
    # sweep still reports it as missing.
    assert "arjun" not in required_tools(TOOLS, ["recon", "fingerprint", "triage"])


def test_phases_outside_the_request_do_not_pull_tools_in():
    assert required_tools(TOOLS, ["hunt"]) == set()
    assert required_tools(TOOLS, []) == set()


def test_blocking_is_the_intersection_of_degraded_and_required():
    report = HealthReport((Verdict("nuclei", False, "impossible_speed", "10393ms"),
                           Verdict("google-dork", False, "empty_output", "0 bytes"),
                           Verdict("gau", True)))
    assert report.ok is False
    assert {v.tool for v in report.degraded} == {"nuclei", "google-dork"}
    assert {v.tool for v in report.blocking({"nuclei", "gau"})} == {"nuclei"}


def test_an_all_ok_report_is_ok_and_blocks_nothing():
    report = HealthReport((Verdict("gau", True), Verdict("nuclei", True)))
    assert report.ok is True
    assert report.blocking({"gau", "nuclei"}) == ()


def test_fix_hint_is_actionable_per_reason():
    assert "update-templates" in fix_hint(Verdict("nuclei", False, "impossible_speed"))
    assert "Dockerfile" in fix_hint(Verdict("gowitness", False, "binary_missing"))
    assert fix_hint(Verdict("x", True)) == ""


def test_lines_name_the_tool_reason_and_fix():
    report = HealthReport((Verdict("gowitness", False, "binary_missing", "exit 127"),))
    text = "\n".join(report.lines())
    assert "gowitness" in text and "binary_missing" in text and "exit 127" in text


GAU_TP = {"name": "gau", "invoke": "gau {target}",
          "health": {"net_class": "third-party-passive", "degrade_policy": "block",
                     "required_for": ["recon"]}}
SUBFINDER_TP = {"name": "subfinder", "invoke": "subfinder -d {target}",
                "health": {"net_class": "third-party-passive", "degrade_policy": "warn",
                           "required_for": ["recon"]}}


def test_bare_egress_tools_names_third_party_passive_tools():
    assert bare_egress_tools([GAU_TP, SUBFINDER_TP, NUCLEI, ARJUN]) == {"gau", "subfinder"}


def test_bare_egress_tools_ignores_other_net_classes():
    assert bare_egress_tools([NUCLEI, ARJUN]) == set()


def test_bare_egress_tools_empty_input_is_empty():
    assert bare_egress_tools([]) == set()
    assert bare_egress_tools(None) == set()
