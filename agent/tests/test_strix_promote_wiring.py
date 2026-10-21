"""The strix_exploit block seeds strix findings as native leads and bounded-re-hunts
them. Under --mock (FakeProvider) it seeds only (no real hunt); with a real provider
a confirming re-hunt promotes a finding to a candidate the subsequent phases report."""
import json
import types

import pytest

from amaterasu.agent import orchestrator
from amaterasu.agent.blackboard import Apex, Subdomain
from amaterasu.agent.provider import FakeProvider


def _seed_triaged(base, host="localhost"):
    # pre-seed an OPEN priority-class candidate so strix_exploit's narrowed
    # _strix_has_open_priority_target gate opens (confirmed entries no longer count)
    apex = Apex(base / host)
    apex.state["subdomains"] = [{"host": host}]
    apex.save()
    sd = Subdomain(base / host, host)
    sd.state.setdefault("candidates", []).append(
        {"vuln_class": "sqli", "url": f"http://{host}/seed"})
    sd.save()


def _strix_output(tmp_path, endpoint):
    run = tmp_path / "strix_runs"
    run.mkdir(parents=True, exist_ok=True)
    (run / "vulnerabilities.json").write_text(json.dumps([
        {"id": "f1", "title": "sqli", "endpoint": endpoint, "severity": "critical"}]))
    return run


def _events(apex):
    return [json.loads(l) for l in (apex.dir / "events.jsonl").read_text().splitlines()]


def test_strix_promote_mock_seeds_only(tmp_path, monkeypatch):
    _seed_triaged(tmp_path)
    run_dir = _strix_output(tmp_path, "http://localhost/x?q=1")
    import amaterasu.arsenal.runner as _rn
    monkeypatch.setattr(_rn, "run_tool",
                        lambda *a, **k: types.SimpleNamespace(
                            ran=True, exit_code=0, stdout=f"Output {run_dir}",
                                timed_out=False, graceful=None),
                        raising=False)
    # mock => _hunt_one_lead must never run
    monkeypatch.setattr(orchestrator, "_hunt_one_lead",
                        lambda *a, **k: pytest.fail("real hunt under mock"))

    apex = orchestrator.run("localhost", in_scope=["localhost"], base=tmp_path,
                            provider=FakeProvider([]),
                            runner_fn=lambda tool, target: types.SimpleNamespace(stdout=""),
                            query_fn=lambda text: [], phases=["strix_exploit"])
    promoted = [r for r in _events(apex) if r["type"] == "strix_promoted"]
    assert promoted, "strix_promoted event not emitted"
    d = promoted[0]["detail"]
    assert d["seeded"] >= 1 and d["rehunted"] == 0 and d["confirmed"] == 0


def test_strix_promote_confirms_via_rehunt(tmp_path, monkeypatch):
    _seed_triaged(tmp_path)
    run_dir = _strix_output(tmp_path, "http://localhost/x?q=1")
    import amaterasu.arsenal.runner as _rn
    monkeypatch.setattr(_rn, "run_tool",
                        lambda *a, **k: types.SimpleNamespace(
                            ran=True, exit_code=0, stdout=f"Output {run_dir}",
                                timed_out=False, graceful=None),
                        raising=False)
    # a confirming native re-hunt: returns one gated candidate; validate says real
    monkeypatch.setattr(orchestrator, "_hunt_one_lead",
                        lambda item, **k: {"data": [{"vuln_class": item["vuln_class"],
                                                     "url": item["url"], "response": "x"}]})
    monkeypatch.setattr(orchestrator, "_validate_candidate", lambda c, **k: True)
    monkeypatch.setattr(orchestrator.evidence_mod, "gate",
                        lambda c, allows, proof_check=None: {
                            "verdict": "candidate", "evidence_source": "replay", "reason": "ok"})

    class _Prov:   # NOT a FakeProvider -> re-hunt is active
        def complete(self, *a, **k): return ""
        def close(self): pass

    apex = orchestrator.run("localhost", in_scope=["localhost"], base=tmp_path,
                            provider=_Prov(),
                            runner_fn=lambda tool, target: types.SimpleNamespace(stdout=""),
                            query_fn=lambda text: [], phases=["strix_exploit", "validate"])
    promoted = [r for r in _events(apex) if r["type"] == "strix_promoted"][0]["detail"]
    assert promoted["rehunted"] == 1 and promoted["confirmed"] == 1
    sd = apex.subdomain("localhost")
    assert any(c.get("url") == "http://localhost/x?q=1" for c in sd.state["candidates"])
