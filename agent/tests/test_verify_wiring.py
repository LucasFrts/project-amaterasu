"""Lever 2 wiring: an injected verify_fn annotates a candidate and emits a
`verify` event before validate, without owning the promote decision."""
import json

from amaterasu.agent.orchestrator import run
from amaterasu.agent.provider import FakeProvider


def _runner_fn(tool, target):
    class _R:
        stdout = "api.t.com\n" if tool == "subfinder" else ""
    return _R()


def test_verify_fn_annotates_and_emits_event(tmp_path, monkeypatch):
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)

    provider = FakeProvider([
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.5,"evidence":""}]\n```',  # triage
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl https://api.t.com/x","request":"GET /x HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',  # hunt candidate
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',  # validate
        '```json\n{"summary":"done"}\n```',  # report
    ])

    seen = []

    def verify_fn(cand):
        seen.append(cand.get("vuln_class"))
        return {"real": True, "why": "reproduced"}

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=_runner_fn, query_fn=lambda t: [],
               seed_surface=[{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}],
               max_hunts=4, verify_fn=verify_fn)

    assert "lfi" in seen  # the candidate was adversarially re-tested
    rec = [json.loads(l) for l in (apex.dir / "events.jsonl").read_text().splitlines()]
    verify_events = [e for e in rec if e.get("type") == "verify"]
    assert verify_events and verify_events[0]["detail"]["real"] is True
