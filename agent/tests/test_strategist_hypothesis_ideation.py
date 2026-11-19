"""Item 3: the `hypothesis` layer must emit REAL attack-idea text (what to try +
why + oracle), distinct from the gate-status probe ledger, and brief the hunter
with it. The ideation is the Strategist's own reflection output — surfaced, not a
new LLM call."""
from amaterasu.agent.strategist import (Strategist, StrategistLedger,
                                        TargetTheory, reflect_body)


# --- TargetTheory renders its hypotheses as concrete attack ideas -------------

def test_attack_hypotheses_render_claim_move_and_confidence():
    t = TargetTheory(hypotheses=[
        {"claim": "image-proxy fetches attacker URL",
         "next_move": "GET /proxy?url=http://169.254.169.254/ — oracle: metadata JSON in body",
         "confidence": 0.7, "vuln_class": "ssrf"},
        {"claim": "no attack here", "next_move": "", "confidence": 0.1},  # dropped (no move)
    ])
    ideas = t.attack_hypotheses()
    assert len(ideas) == 1
    assert "image-proxy fetches attacker URL" in ideas[0]
    assert "169.254.169.254" in ideas[0]           # the concrete next move
    assert "ssrf" in ideas[0].lower()


def test_attack_hypotheses_empty_when_no_hypotheses():
    assert TargetTheory().attack_hypotheses() == []


def test_briefing_includes_top_attack_hypothesis():
    t = TargetTheory(
        strategy={"focus_class": "ssrf", "why": "image-proxy"},
        impact_bet={"claim": "metadata read", "needs_to_confirm": "169.254"},
        hypotheses=[{"claim": "proxy SSRF", "vuln_class": "ssrf",
                     "next_move": "fetch 169.254.169.254, expect metadata JSON",
                     "confidence": 0.7}])
    brief = t.briefing()
    assert "ssrf" in brief                              # existing focus kept
    assert "metadata read" in brief                     # existing impact_bet kept
    assert "169.254.169.254" in brief                   # NEW: attack idea briefed to hunter


# --- Strategist.reflect emits hypothesis events with attack-idea text ---------

class _RecStore:
    def __init__(self):
        self.added = []
    def add(self, recs):
        self.added.extend(recs)


class _Writer:
    def __init__(self):
        self.store = _RecStore()


class _Elog:
    def __init__(self):
        self.events = []
    def emit(self, kind, **kw):
        self.events.append({"kind": kind, **kw})
        return "id"


_THEORY_REPLY = {"data": {
    "strategy": {"focus_class": "ssrf", "why": "image-proxy"},
    "impact_bet": {"claim": "metadata read", "needs_to_confirm": "169.254"},
    "hypotheses": [
        {"claim": "image-proxy SSRF", "vuln_class": "ssrf", "confidence": 0.7,
         "next_move": "GET /proxy?url=http://169.254.169.254/ ; oracle: metadata JSON"},
    ],
}, "raw": ""}


def _mk(elog):
    def _run_agent(role, body, in_scope, **kw):
        return _THEORY_REPLY
    s = Strategist(provider=object(), in_scope=["*.acme.com"],
                   run_store=object(), target_store=None, memory_writer=_Writer(),
                   model="m", ledger=StrategistLedger(9, floor_seconds=0),
                   run_agent_fn=_run_agent, recall_fn=lambda *a, **k: [], elog=elog)
    return s


def test_reflect_emits_strategist_hypothesis_event_with_idea_text():
    elog = _Elog()
    s = _mk(elog)
    s.reflect("api.acme.com", {"suspected": [{"vuln_class": "ssrf"}]},
              trigger="probe_interval", lead_key="k1")
    hyp = [e for e in elog.events
           if e["kind"] == "hypothesis" and e.get("detail", {}).get("source") == "strategist"]
    assert hyp, "strategist must emit a hypothesis event carrying an attack idea"
    detail = hyp[0]["detail"]
    assert "169.254.169.254" in detail["idea"]          # real attack-idea text
    assert detail["vuln_class"] == "ssrf"
    assert "reason" not in detail or detail.get("idea")  # NOT the bare gate-status ledger


def test_reflect_strategist_hypothesis_distinct_from_gate_status():
    """The strategist hypothesis event carries `idea`; the gate-status one (emitted
    elsewhere in the orchestrator) carries only `reason`. They must be separable."""
    elog = _Elog()
    s = _mk(elog)
    s.reflect("api.acme.com", {"suspected": [{"vuln_class": "ssrf"}]},
              trigger="probe_interval", lead_key="k1")
    hyp = [e for e in elog.events if e["kind"] == "hypothesis"]
    assert all("idea" in e["detail"] for e in hyp)       # every strategist-emitted one has idea


def test_reflect_body_asks_for_concrete_next_move():
    body = reflect_body("api.acme.com", "CONFIRMED=1 ...", [])
    low = body.lower()
    assert "oracle" in low                                # expected-oracle requested
    assert "injection" in low or "next_move" in body     # injection point / concrete move
