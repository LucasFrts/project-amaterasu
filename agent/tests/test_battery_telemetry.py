from amaterasu.agent import cost_report
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex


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


def test_cost_report_counts_battery():
    events = [
        {"type": "battery_oracle", "detail": {"vuln_class": "xss", "tier": "strong"}},
        {"type": "battery_oracle", "detail": {"vuln_class": "sqli", "tier": "weak"}},
        {"type": "battery_oracle", "detail": {"vuln_class": "cors", "tier": "none"}},
        {"type": "subsystem", "detail": {"name": "battery_bridge", "confirmed": 2}},
    ]
    out = cost_report.analyze_run(events)
    assert out["battery"] == {"sent": 3, "strong": 1, "weak": 1, "confirmed_via_gate": 2}
    text = cost_report._format(out)
    assert "battery:" in text
