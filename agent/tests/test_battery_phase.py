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


def test_battery_phase_refresh_reruns_and_replaces_brief(tmp_path):
    apex = _apex(tmp_path)
    n1 = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect)
    assert n1 == 1
    n_results_first = len(apex.subdomain("h").state["battery"]["results"])
    n2 = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect, refresh=True)
    assert n2 == 1
    brief = apex.subdomain("h").state["battery"]
    # replaced wholesale, not appended/merged: same count, not grown
    assert len(brief["results"]) == n_results_first


def test_refresh_does_not_duplicate_surface_leads(tmp_path):
    # exercise the real add_surface dedup (agent/blackboard.py:42-50) that
    # _battery_signals_to_surface relies on, since _battery_phase/_run_battery
    # themselves never call add_surface.
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    sd.state["battery"] = {"signals": [{"url": "http://h/warm?x=1", "param": "x",
                                         "vuln_class": "ssrf", "oracle_type": "warm"}]}
    sd.save()
    first = orch._battery_signals_to_surface(sd)
    assert first  # actually promoted a lead
    before = len(sd.state.get("surface", []))
    second = orch._battery_signals_to_surface(sd)
    assert second  # same signal, still returned (promotion attempted again)
    assert len(sd.state.get("surface", [])) == before  # but not duplicated
