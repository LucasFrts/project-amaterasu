# agent/tests/test_strategist_distill.py
from amaterasu.agent.strategist import Strategist, StrategistLedger


class _Store:
    def __init__(self, hits=None):
        self.added = []
        self._hits = hits or []
    def add(self, recs):
        self.added.extend(recs)
    def search(self, q, k):
        return self._hits


def _mk(target_store, run_agent_fn, reflections=0):
    s = Strategist(provider=object(), in_scope=[], run_store=_Store(),
                   target_store=target_store, memory_writer=None, model="m",
                   ledger=StrategistLedger(9, floor_seconds=0),
                   run_agent_fn=run_agent_fn, recall_fn=lambda *a, **k: [])
    s._reflections = reflections
    return s


def _distill_reply(*a, **k):
    return {"data": [{"claim": "image-proxy SSRF confirmed on v14",
                      "vuln_class": "ssrf", "text": "durable note"}], "raw": ""}


def test_distill_gated_out_when_no_signal():
    ts = _Store()
    s = _mk(ts, _distill_reply, reflections=1)          # <2 reflections, 0 confirmed
    assert s.distill(confirmed_count=0, apex_host="acme.com") == 0
    assert ts.added == []


def test_distill_runs_on_confirmed_finding():
    ts = _Store()
    s = _mk(ts, _distill_reply, reflections=0)
    n = s.distill(confirmed_count=1, apex_host="acme.com")
    assert n == 1
    assert ts.added[0].kind == "target-theory"


def test_distill_runs_on_enough_reflections():
    ts = _Store()
    s = _mk(ts, _distill_reply, reflections=2)
    assert s.distill(confirmed_count=0, apex_host="acme.com") == 1


def test_distill_no_target_store_is_zero():
    s = _mk(None, _distill_reply, reflections=5)
    assert s.distill(confirmed_count=9, apex_host="acme.com") == 0


def test_distill_swallows_provider_error():
    ts = _Store()
    def boom(*a, **k):
        raise RuntimeError("down")
    s = _mk(ts, boom, reflections=5)
    assert s.distill(confirmed_count=1, apex_host="acme.com") == 0
    assert ts.added == []
