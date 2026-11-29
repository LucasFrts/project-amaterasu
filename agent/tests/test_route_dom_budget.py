"""_route_dom_xss_leads is BOUNDED (2026-11-29): the surfaced dom-sink list (24+
candidates) drove the full settle-gated oracle battery on each, a multi-minute grind
that ate ~5h of a full eval. Dedupe + candidate cap + a wall-clock budget bound it
without changing what confirms."""
import time

from amaterasu.agent.orchestrator import _route_dom_xss_leads

_ORACLE = lambda *a, **k: {"global_set": False}   # non-None backend present


def test_route_dedupes_by_url_and_param():
    seen = []

    def check(cand, **k):
        seen.append((cand["url"], cand.get("param")))
        return None

    cands = [{"url": "u", "param": "q"}, {"url": "u", "param": "q"},
             {"url": "u", "param": "r"}, {"url": "u2", "param": "q"}]
    _route_dom_xss_leads(cands, scope_gate=None, dom_oracle_fn=_ORACLE, check_fn=check)
    assert seen == [("u", "q"), ("u", "r"), ("u2", "q")]   # the dup dropped


def test_route_caps_candidate_count():
    seen = []

    def check(cand, **k):
        seen.append(cand["url"])
        return None

    cands = [{"url": f"u{i}", "param": "q"} for i in range(20)]
    _route_dom_xss_leads(cands, scope_gate=None, dom_oracle_fn=_ORACLE,
                         check_fn=check, max_cands=5)
    assert len(seen) == 5


def test_route_stops_at_wall_clock_budget():
    def check(cand, **k):
        time.sleep(0.05)
        return None

    cands = [{"url": f"u{i}", "param": "q"} for i in range(100)]
    t0 = time.monotonic()
    _route_dom_xss_leads(cands, scope_gate=None, dom_oracle_fn=_ORACLE,
                         check_fn=check, budget_s=0.15, max_cands=1000)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0            # stopped at ~0.15s, not 100*0.05=5s


def test_route_still_stages_executed_within_budget():
    def check(cand, **k):
        return {"executed": True} if cand["url"] == "hit" else None

    cands = [{"url": "miss", "param": "q"}, {"url": "hit", "param": "q"}]
    out = _route_dom_xss_leads(cands, scope_gate=None, dom_oracle_fn=_ORACLE,
                               check_fn=check)
    assert len(out) == 1
    assert out[0]["url"] == "hit" and out[0]["vuln_class"] == "xss"


def test_route_uses_config_defaults_when_unset():
    # No budget/max passed -> pulls DOM_ROUTE_* from config (not unbounded).
    from amaterasu.agent import config
    seen = []

    def check(cand, **k):
        seen.append(cand["url"])
        return None

    cands = [{"url": f"u{i}", "param": "q"} for i in range(config.DOM_ROUTE_MAX_CANDS + 10)]
    _route_dom_xss_leads(cands, scope_gate=None, dom_oracle_fn=_ORACLE, check_fn=check)
    assert len(seen) == config.DOM_ROUTE_MAX_CANDS
