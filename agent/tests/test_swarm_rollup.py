from amaterasu.agent import swarm_bus as sb
from amaterasu.agent.blackboard import Apex


def test_rollup_folds_bus_findings_deduped(tmp_path):
    apex = Apex(tmp_path)
    f = {"vuln_class": "idor", "poc": "GET /api/u/2", "host": "x.com", "title": "IDOR"}
    sb.emit(tmp_path, "finding", f)
    sb.emit(tmp_path, "finding", f)  # duplicate from another owner
    apex.rollup()
    idors = [c for c in apex.state["confirmed"] if c.get("vuln_class") == "idor"]
    assert len(idors) == 1
    assert idors[0].get("source") == "bus"


def test_rollup_without_bus_is_noop(tmp_path):
    apex = Apex(tmp_path)
    apex.rollup()
    assert apex.state["confirmed"] == []
