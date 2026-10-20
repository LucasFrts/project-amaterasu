from __future__ import annotations
import json
from amaterasu.agent.analog_strategist import strategy_brief, apply_strategy_brief


_BRIEF = {"internal_model": "multi-tenant spaces",
          "scenarios": [{"title": "cross-space read", "why": "shared index",
                         "vuln_class": "idor"},
                        {"title": "weird", "why": "x", "vuln_class": "not-a-class"}],
          "business_logic_hypotheses": [{"title": "negative qty refund",
                                         "why": "no floor check",
                                         "evidence": "cart.js:40"}]}


def _run_ok(body): return "```json\n" + json.dumps(_BRIEF) + "\n```"


def test_parses_well_formed_brief():
    b = strategy_brief({"server": {}}, [{"sector": "fintech"}], "src summary",
                       "x.com", run_fn=_run_ok, sandbox=False, budget_ok=True)
    assert b["internal_model"] == "multi-tenant spaces"
    assert len(b["scenarios"]) == 2


def test_sandbox_returns_none():
    assert strategy_brief({}, [], "", "x", run_fn=_run_ok, sandbox=True, budget_ok=True) is None


def test_no_budget_returns_none():
    assert strategy_brief({}, [], "", "x", run_fn=_run_ok, sandbox=False, budget_ok=False) is None


def test_malformed_reply_fails_open():
    assert strategy_brief({}, [], "", "x", run_fn=lambda b: "not json at all",
                          sandbox=False, budget_ok=True) is None


def test_apply_routes_hypotheses_and_scenarios():
    state = {"suspected": [], "hypotheses": []}
    from amaterasu.agent.triage import merge_suspected
    from amaterasu.agent.orchestrator import _merge_hypotheses
    apply_strategy_brief(_BRIEF, state, "x.com",
                         merge_suspected_fn=merge_suspected,
                         merge_hypotheses_fn=_merge_hypotheses)
    # business-logic hypothesis landed, unconfirmed, never in confirmed
    assert any(h["vuln_class"] == "business-logic" and h["confirmed"] is False
               for h in state["hypotheses"])
    assert "confirmed" not in state or not state.get("confirmed")
    # scenario with a canonical class merged into suspected; junk class dropped
    classes = {s["vuln_class"] for s in state["suspected"]}
    assert "idor" in classes
    assert "not-a-class" not in classes


def test_multiple_bl_hypotheses_not_collapsed():
    from amaterasu.agent.orchestrator import _merge_hypotheses
    from amaterasu.agent.triage import merge_suspected
    brief = {"internal_model": "m", "scenarios": [],
             "business_logic_hypotheses": [
                 {"title": "neg qty refund", "why": "a", "evidence": "cart.js:1"},
                 {"title": "coupon stack", "why": "b", "evidence": "promo.js:2"},
                 {"title": "tenant skip", "why": "c", "evidence": "auth.js:3"}]}
    state = {"suspected": [], "hypotheses": []}
    apply_strategy_brief(brief, state, "x.com",
                         merge_suspected_fn=merge_suspected,
                         merge_hypotheses_fn=_merge_hypotheses)
    assert len(state["hypotheses"]) == 3, "BL hypotheses collapsed"


def test_editorialized_class_admitted():
    from amaterasu.agent.orchestrator import _merge_hypotheses
    from amaterasu.agent.triage import merge_suspected
    brief = {"internal_model": "m", "business_logic_hypotheses": [],
             "scenarios": [{"title": "t", "why": "w", "vuln_class": "SQL Injection"}]}
    state = {"suspected": [], "hypotheses": []}
    apply_strategy_brief(brief, state, "x.com",
                         merge_suspected_fn=merge_suspected,
                         merge_hypotheses_fn=_merge_hypotheses)
    assert any(s["vuln_class"] == "sqli" for s in state["suspected"]), state["suspected"]
