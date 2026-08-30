"""The health report is the regression net for subsystems merged since the last
eval: it must distinguish a subsystem that RAN from one that was silently dead."""
from amaterasu.eval.health_report import grade, render_health_md


def _sub(name, host="h", **detail):
    return {"type": "subsystem", "host": host, "phase": "fingerprint",
            "detail": {"name": name, **detail}}


def test_fired_when_subsystem_emitted():
    g = grade([_sub("fingerprint", products=3)])
    assert g["fingerprint"]["status"] == "FIRED"
    assert g["fingerprint"]["count"] == 1


def test_dead_when_upstream_fired_but_subsystem_silent():
    # fingerprint produced products -> msf_match/cve_match had input and MUST
    # have emitted. Silence here is the exact "silently broken" case.
    g = grade([_sub("fingerprint", products=3)])
    assert g["msf_match"]["status"] == "DEAD"


def test_skipped_when_upstream_never_fired():
    # No fingerprint at all -> downstream had no input; that is not a defect.
    g = grade([])
    assert g["msf_match"]["status"] == "SKIPPED"
    assert g["fingerprint"]["status"] == "DEAD"


def test_error_detail_beats_fired():
    g = grade([_sub("fingerprint", products=1), _sub("msf_match", error="boom")])
    assert g["msf_match"]["status"] == "ERROR"
    assert "boom" in g["msf_match"]["note"]


def test_legacy_event_types_count_as_evidence():
    # payload_forge / recon_dispatch predate the `subsystem` grammar and emit
    # their own types; the report must read those too, not demand a rewrite.
    evs = [_sub("fingerprint", products=1),
           {"type": "payload_forge", "detail": {"cache_hit": False}},
           {"type": "recon_dispatch", "detail": {"screenshots": 2}}]
    g = grade(evs)
    assert g["payload_forge"]["status"] == "FIRED"
    assert g["recon_dispatch"]["status"] == "FIRED"


def test_reached_but_silent_subsystem_is_dead():
    # The hunt phase started, so the forge was reached; silence is a real defect.
    evs = [{"type": "session_start", "detail": {"phases": ["hunt"], "payload_forge": True}},
           {"type": "phase_change", "detail": {"new": "hunt"}}]
    assert grade(evs)["payload_forge"]["status"] == "DEAD"


def test_never_reached_subsystem_is_not_an_alarm():
    # Same config, but the run died before hunt ever started. Alarming here would
    # fire on every aborted run and train the operator to ignore the report.
    evs = [{"type": "session_start", "detail": {"phases": ["hunt"], "payload_forge": True}}]
    assert grade(evs)["payload_forge"]["status"] == "SKIPPED"


def test_finding_gate_needs_a_candidate_at_the_gate():
    cfg = {"type": "session_start", "detail": {"phases": ["validate"]}}
    assert grade([cfg])["finding_gate"]["status"] == "SKIPPED"
    reached = [cfg, {"type": "decision", "detail": {"action": "validate"}}]
    assert grade(reached)["finding_gate"]["status"] == "DEAD"


def test_capabilities_is_not_wired_by_design():
    # capabilities_mcp_server is deliberately absent from provider.DEFAULT_ALLOWED.
    # Grading it DEAD would cry wolf on every single run.
    g = grade([])
    assert g["capabilities"]["status"] == "NOT_WIRED"


def test_render_lists_alarms_first():
    md = render_health_md(grade([_sub("fingerprint", products=3)]))
    assert "msf_match" in md
    assert "DEAD" in md
    # The alarm summary must name the failing subsystems before the full table.
    assert md.index("ALARM") < md.index("| subsystem |")


def test_render_clean_run_says_so():
    evs = [_sub(n) for n in ("fingerprint", "msf_match", "cve_analyst",
                             "policy_gate", "cve_match")]
    evs += [{"type": "payload_forge", "detail": {}},
            {"type": "recon_dispatch", "detail": {}},
            {"type": "recon_theory", "detail": {}},
            {"type": "finding", "detail": {}},
            {"type": "triage_batch", "detail": {}}]
    md = render_health_md(grade(evs))
    assert "ALARM" not in md
    assert "no dead subsystems" in md
