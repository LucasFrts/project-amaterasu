from amaterasu.agent.strategist import Strategist, StrategistLedger, TargetTheory


class _RecStore:
    def __init__(self):
        self.added = []
    def add(self, recs):
        self.added.extend(recs)


class _Writer:
    def __init__(self):
        self.store = _RecStore()


def _run_agent_ok(role, body, in_scope, **kw):
    assert kw.get("tools_on") is False          # read-only: no attack surface
    return {"data": {"strategy": {"focus_class": "ssrf", "why": "image-proxy"},
                     "impact_bet": {"claim": "metadata read", "needs_to_confirm": "169.254"}},
            "raw": ""}


def _mk(ledger=None, run_agent_fn=_run_agent_ok, recall_fn=lambda *a, **k: []):
    w = _Writer()
    s = Strategist(provider=object(), in_scope=["*.acme.com"],
                   run_store=object(), target_store=None, memory_writer=w,
                   model="m", ledger=ledger or StrategistLedger(9, floor_seconds=0),
                   run_agent_fn=run_agent_fn, recall_fn=recall_fn)
    return s, w


def test_reflect_produces_persists_and_briefs():
    s, w = _mk()
    t = s.reflect("api.acme.com", {"hypotheses": []},
                  trigger="probe_interval", lead_key="k1")
    assert isinstance(t, TargetTheory) and t.strategy["focus_class"] == "ssrf"
    assert s.current_theory is t
    assert len(w.store.added) == 1 and w.store.added[0].kind == "reflection"
    assert "ssrf" in s.current_briefing()


def test_reflect_gated_out_returns_none_no_persist():
    s, w = _mk()
    t = s.reflect("h", {}, trigger="", lead_key="k1")     # no trigger -> gated
    assert t is None and w.store.added == []
    assert s.current_briefing() == ""


def test_reflect_swallows_provider_error():
    def boom(*a, **k):
        raise RuntimeError("provider down")
    s, w = _mk(run_agent_fn=boom)
    t = s.reflect("h", {}, trigger="probe_interval", lead_key="k1")
    assert t is None                                       # fail-safe
    assert s.current_theory is None


def test_reflect_malformed_reply_returns_none():
    s, w = _mk(run_agent_fn=lambda *a, **k: {"data": "not a theory", "raw": ""})
    t = s.reflect("h", {}, trigger="probe_interval", lead_key="k1")
    assert t is None and w.store.added == []


def test_budget_consumed_only_on_real_theory():
    led = StrategistLedger(9, floor_seconds=0)
    before = led.remaining
    s, w = _mk(ledger=led, run_agent_fn=lambda *a, **k: {"data": "bad", "raw": ""})
    s.reflect("h", {}, trigger="probe_interval", lead_key="k1")
    assert led.remaining == before                         # no theory -> no spend
