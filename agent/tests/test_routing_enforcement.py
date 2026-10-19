import json

from amaterasu.agent.orchestrator import run
from amaterasu.agent.provider import FakeProvider


def _runner_fn(tool, target):
    class _R:
        stdout = "api.t.com\n" if tool == "subfinder" else ""
    return _R()


def _query_fn(text):
    return []


def test_no_specialist_event_emitted_once(tmp_path, monkeypatch):
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)

    # triage returns nothing; the two seeded surface items drive the leads.
    provider = FakeProvider(["```json\n[]\n```"] + ["```json\n[]\n```"] * 12)

    seed_surface = [
        {"url": "https://api.t.com/a", "param": "p", "vuln_class": "ssrf", "impact_tier": 0},
        {"url": "https://api.t.com/b", "param": "q", "vuln_class": "sector-intel", "impact_tier": 0},
    ]

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=_runner_fn, query_fn=_query_fn,
               seed_surface=seed_surface, max_hunts=6,
               phases=["recon", "fingerprint", "triage", "hunt"])

    rec = [json.loads(l) for l in (apex.dir / "events.jsonl").read_text().splitlines()]
    ns = [e for e in rec if e.get("type") == "no_specialist"]
    classes = {e["detail"]["vuln_class"] for e in ns}
    # sector-intel has no specialist skill -> flagged; ssrf has one -> not flagged
    assert "sector-intel" in classes
    assert "ssrf" not in classes
    # idempotent: flagged once per (host, class)
    assert len([e for e in ns if e["detail"]["vuln_class"] == "sector-intel"]) == 1
