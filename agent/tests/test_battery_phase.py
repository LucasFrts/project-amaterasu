"""Battery phase (pre-hunt, seed-only) — writes the brief the hunt reads."""

from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex


def _apex(tmp_path, host="h"):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain(host, live=True, tech=[])
    sd = apex.subdomain(host)
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.state["surface"] = [{"url": "http://h/s?q=1", "param": "q", "vuln_class": "xss"}]
    sd.state["suspected"] = [{"vuln_class": "xss", "confidence": 0.8}]
    sd.save()
    return apex


def _reflect(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": f"<div><script>{url}</script></div>"}


def _benign(method, url, headers, body):
    return {"status": 404, "headers": {}, "body": "not found"}


def test_run_battery_writes_brief(tmp_path):
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_reflect)
    assert "xss" in brief["confirmed_classes"]
    assert brief["staged_candidates"]
    # persisted to state for the hunt to read
    assert apex.subdomain("h").state["battery"]["confirmed_classes"]


def test_run_battery_clears_class_when_no_hit(tmp_path):
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_benign)
    assert "xss" not in brief["confirmed_classes"]
    assert "xss" in brief["cleared_classes"]


def test_battery_phase_idempotent_on_resume(tmp_path):
    apex = _apex(tmp_path)
    n1 = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect)
    assert n1 == 1
    # second entry: host already battered -> skipped, no duplicate work
    n2 = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect)
    assert n2 == 0
    assert apex.subdomain("h").state["battery"]["confirmed_classes"] == ["xss"]
