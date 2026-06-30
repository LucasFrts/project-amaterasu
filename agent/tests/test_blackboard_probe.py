from amaterasu.agent import config
from amaterasu.agent.blackboard import Apex


def _sub(tmp_path):
    apex = Apex(tmp_path / "t")
    apex.add_subdomain("h.example.com", live=True, tech=[])
    return apex.subdomain("h.example.com")


def test_defaults_present(tmp_path):
    sd = _sub(tmp_path)
    assert sd.state["hypotheses"] == []
    assert sd.state["probe_memory"] == []


def test_add_hypothesis_persists(tmp_path):
    sd = _sub(tmp_path)
    sd.add_hypothesis({"vuln_class": "ssrf"}, {"verdict": "hypothesis", "reason": "no_probe"})
    assert sd.state["hypotheses"][0]["vuln_class"] == "ssrf"
    assert sd.state["hypotheses"][0]["_gate"]["reason"] == "no_probe"
    # reloaded from disk
    from amaterasu.agent.blackboard import Subdomain
    again = Subdomain(sd.dir.parent, "h.example.com")
    assert len(again.state["hypotheses"]) == 1


def test_probe_memory_ring_capped(tmp_path):
    sd = _sub(tmp_path)
    for i in range(config.PROBE_MEMORY_CAP + 5):
        sd.add_probe_memory({"param": f"p{i}", "observed": "x"})
    assert len(sd.state["probe_memory"]) == config.PROBE_MEMORY_CAP
    # oldest dropped, newest kept
    assert sd.state["probe_memory"][-1]["param"] == f"p{config.PROBE_MEMORY_CAP + 4}"
