from amaterasu.agent import config
from amaterasu.agent import cost_report
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.battery.executor import DEFAULT_MAX_SCENARIOS


class _RecElog:
    def __init__(self):
        self.events = []

    def emit(self, etype, **kw):
        self.events.append((etype, kw.get("detail") or {}))

    def subsystem(self, name, **kw):
        self.events.append(("subsystem", {"name": name, **kw}))


def _reflect(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": f"<script>{url}</script>"}


def test_battery_events_emitted(tmp_path):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.state["surface"] = [{"url": "http://h/s?q=1", "param": "q", "vuln_class": "xss"}]
    sd.state["suspected"] = [{"vuln_class": "xss", "confidence": 0.8}]
    sd.save()
    elog = _RecElog()
    orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect, elog=elog)
    assert any(e[0] == "battery_oracle" for e in elog.events)
    assert any(e[0] == "subsystem" and e[1].get("name") == "battery" for e in elog.events)


def test_battery_subsystem_event_carries_budget_counters(tmp_path):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.state["surface"] = [{"url": "http://h/s?q=1", "param": "q", "vuln_class": "xss"}]
    sd.state["suspected"] = [{"vuln_class": "xss", "confidence": 0.8}]
    sd.save()
    elog = _RecElog()
    orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect, elog=elog)
    subsystem_calls = [kw for (etype, kw) in elog.events
                       if etype == "subsystem" and kw.get("name") == "battery"]
    assert subsystem_calls, "no battery subsystem event emitted"
    ev = subsystem_calls[-1]
    assert {"scenarios_assembled", "scenarios_dropped_over_budget", "budget",
            "not_judgeable", "scenarios_executed", "scenarios_never_sent"} <= set(ev)
    # Presence alone passes with every counter at 0 — pin real values too, or
    # this test is dead weight (it would still pass against the pre-fix code
    # that reported assembled=400 while only ~100 scenarios ever sent).
    assert ev["scenarios_assembled"] > 0
    assert ev["budget"] == config.BATTERY_SCENARIO_BUDGET


def test_large_corpus_telemetry_reflects_what_actually_ran(tmp_path):
    """I3: assemble() can admit far more scenarios (up to BATTERY_SCENARIO_BUDGET=
    400) than the executor's own send cap (DEFAULT_MAX_SCENARIOS=100) will ever
    send. Before the fix, scenarios_assembled=400 was reported with no sign that
    only a fraction of those ever sent — scenarios_executed must reflect the real
    send count, and scenarios_never_sent must be the (assembled - executed) gap,
    non-zero once the corpus exceeds the send cap."""
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    sd.state["fingerprint"] = {"server": "nginx"}
    # A corpus far larger than both the send cap (100) and comfortably inside
    # the assembly budget (400) once deduped/matched against distinct URLs.
    sd.state["surface"] = [
        {"url": f"http://h/s{i}?q=1", "param": "q", "vuln_class": "xss"}
        for i in range(250)
    ]
    sd.state["suspected"] = [{"vuln_class": "xss", "confidence": 0.8}]
    sd.save()
    elog = _RecElog()
    orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect, elog=elog)
    subsystem_calls = [kw for (etype, kw) in elog.events
                       if etype == "subsystem" and kw.get("name") == "battery"]
    ev = subsystem_calls[-1]
    assert ev["scenarios_executed"] <= DEFAULT_MAX_SCENARIOS
    assert ev["scenarios_never_sent"] > 0
    assert ev["scenarios_never_sent"] == ev["scenarios_assembled"] - ev["scenarios_executed"]


def test_skipped_host_emits_loud_reason(tmp_path):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.state["surface"] = []
    sd.state["battery"] = {"confirmed_classes": [], "signals": [],
                           "cleared_classes": [], "staged_candidates": [],
                           "results": []}
    sd.save()
    elog = _RecElog()
    # refresh defaults False -> the already-battered host is skipped, not re-run.
    ran = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect, elog=elog)
    assert ran == 0
    skipped = [detail for (etype, detail) in elog.events if etype == "battery_skipped"]
    assert skipped and skipped[0].get("reason")


def test_errored_host_emits_distinct_skip_reason(tmp_path):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.state["surface"] = []
    sd.save()
    elog = _RecElog()

    def _boom(sd_, *, base_url, in_scope, send_fn, budget=None):
        raise RuntimeError("battery blew up")

    orig = orch._run_battery
    orch._run_battery = _boom
    try:
        ran = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect, elog=elog)
    finally:
        orch._run_battery = orig
    assert ran == 0
    reasons = {detail.get("reason") for (etype, detail) in elog.events
               if etype == "battery_skipped"}
    assert reasons == {"error"}
    # distinct from the already-battered skip reason, so a reader can tell
    # "it crashed" from "it was already done".
    assert "already-battered" not in reasons


def test_count_battery_escalations_keys_off_reason_not_just_type():
    events = [
        {"type": "lead_escalated", "detail": {"reason": "battery_escalation"}},
        {"type": "lead_escalated", "detail": {"reason": "battery_escalation"}},
        # same event type, different reason -> must NOT count
        {"type": "lead_escalated", "detail": {"reason": "other"}},
        {"type": "lead_skipped", "detail": {"reason": "battery_escalation"}},
    ]
    assert orch.count_battery_escalations(events) == 2


def test_cost_report_counts_battery():
    events = [
        {"type": "battery_oracle", "detail": {"vuln_class": "xss", "tier": "strong"}},
        {"type": "battery_oracle", "detail": {"vuln_class": "sqli", "tier": "weak"}},
        {"type": "battery_oracle", "detail": {"vuln_class": "cors", "tier": "none"}},
        {"type": "subsystem", "detail": {"name": "battery_bridge", "confirmed": 2}},
    ]
    out = cost_report.analyze_run(events)
    assert out["battery"] == {"sent": 3, "strong": 1, "weak": 1, "confirmed_via_gate": 2,
                              "escalations": 0}
    text = cost_report._format(out)
    assert "battery:" in text
