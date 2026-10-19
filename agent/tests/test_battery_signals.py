from amaterasu.agent import orchestrator as orch
from amaterasu.agent.battery.oracle import OracleResult
from amaterasu.agent.blackboard import Apex


def test_battery_brief_signal_carries_clean_url_and_param():
    # the executor records the injected request URL AND the clean endpoint URL +
    # param; the weak signal must use the CLEAN pair, not the attack URL.
    results = [{
        "vuln_class": "xss", "tier": "weak",
        "oracle": OracleResult(True, "weak", "reflection", {}),
        "request": {"method": "GET", "url": "http://h/s?q=%27%3Cmarker%3E"},
        "endpoint_url": "http://h/s", "param": "q", "refused": None,
    }]
    brief = orch._battery_brief(results)
    sig = brief["signals"][0]
    assert sig["url"] == "http://h/s"
    assert sig["param"] == "q"
    assert "%27" not in sig["url"] and "%3C" not in sig["url"]


def _apex(tmp_path, surface=None, signals=None):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    sd.state["surface"] = surface or []
    sd.state["battery"] = {"signals": signals or [], "confirmed_classes": [],
                           "cleared_classes": [], "staged_candidates": [], "results": []}
    sd.save()
    return apex


def test_signals_become_surface_leads(tmp_path):
    apex = _apex(tmp_path, signals=[
        {"url": "http://h/x?q=1", "param": "q", "vuln_class": "xss",
         "source": "battery-signal", "oracle_type": "reflection"}])
    sd = apex.subdomain("h")
    added = orch._battery_signals_to_surface(sd)
    assert added
    surf = apex.subdomain("h").state["surface"]
    leads = [s for s in surf if s.get("source") == "battery-signal"]
    assert leads and leads[0]["oracle_type"] == "reflection"


def test_signal_dedup_against_mined_surface(tmp_path):
    apex = _apex(
        tmp_path,
        surface=[{"url": "http://h/x?q=1", "param": "q", "vuln_class": "xss"}],
        signals=[{"url": "http://h/x?q=1", "param": "q", "vuln_class": "xss",
                  "source": "battery-signal", "oracle_type": "reflection"}])
    sd = apex.subdomain("h")
    before = len(sd.state["surface"])
    orch._battery_signals_to_surface(sd)
    after = len(apex.subdomain("h").state["surface"])
    assert after == before  # dedup by (url, param, vuln_class)
