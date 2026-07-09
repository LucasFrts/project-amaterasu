import json

from amaterasu.agent.strategist import TargetTheory


def test_from_reply_parses_full_theory():
    t = TargetTheory.from_reply({
        "hypotheses": [{"claim": "image-proxy SSRF", "confidence": 0.6,
                        "next_move": "test url= param"}],
        "strategy": {"focus_class": "ssrf", "why": "next.js image opt",
                     "deprioritized": ["xss"]},
        "impact_bet": {"claim": "internal metadata read", "needs_to_confirm": "169.254 hit"},
    })
    assert t is not None
    assert t.strategy["focus_class"] == "ssrf"
    assert t.hypotheses[0]["claim"] == "image-proxy SSRF"


def test_from_reply_rejects_non_dict_and_empty():
    assert TargetTheory.from_reply("nope") is None
    assert TargetTheory.from_reply({"unrelated": 1}) is None


def test_briefing_carries_focus_and_impact_bet_no_chrome():
    t = TargetTheory.from_reply({
        "strategy": {"focus_class": "ssrf", "why": "image-proxy"},
        "impact_bet": {"claim": "metadata read", "needs_to_confirm": "169.254"},
    })
    b = t.briefing()
    assert "ssrf" in b and "image-proxy" in b
    assert "metadata read" in b
    assert "chrome" not in b.lower()


def test_briefing_empty_when_no_focus_no_bet():
    t = TargetTheory.from_reply({"hypotheses": []})
    assert t.briefing() == ""


def test_to_record_is_reflection_kind_and_stable_claim():
    t = TargetTheory.from_reply({"strategy": {"focus_class": "ssrf", "why": "x"}})
    r = t.to_record("api.acme.com", "2026-07-09T00:00:00Z")
    assert r.kind == "reflection"
    assert r.host == "api.acme.com"
    assert r.claim == "ssrf"                       # focus is the stable claim
    assert json.loads(r.text)["strategy"]["focus_class"] == "ssrf"
    assert len(r.text) <= 800
