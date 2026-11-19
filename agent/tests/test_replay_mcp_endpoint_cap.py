"""Item 6: the replay + probe_many MCP tools enforce a per-endpoint replay cap so a
single endpoint can't be hammered (the 336x /rest/products/search drain)."""
from amaterasu.agent import replay as replay_mod
from amaterasu.agent.mcp import replay_mcp_server as S
from amaterasu.agent.scope_gate import ScopeGate


def _wire(monkeypatch, cap=3):
    """Permissive scope, a no-op send_fn, and a fresh small per-endpoint budget."""
    monkeypatch.setattr(S, "_scope_gate", lambda: ScopeGate(["x.test"]))
    monkeypatch.setattr(replay_mod, "build_send_fn",
                        lambda *a, **k: (lambda m, u, h, b: {"status": 200,
                                                             "headers": {}, "body": "ok"}))
    budget = replay_mod.PerEndpointBudget(per_endpoint=cap)
    monkeypatch.setattr(S, "_REPLAY_ENDPOINT_BUDGET", budget)
    return budget


def test_replay_tool_refuses_over_per_endpoint_cap(monkeypatch):
    _wire(monkeypatch, cap=3)
    url = "https://x.test/rest/products/search?q=a"
    # first cap calls succeed (query varies but the endpoint key is the same)
    for i in range(3):
        r = S._replay(f"https://x.test/rest/products/search?q={i}")
        assert r.get("refused") != "endpoint-budget-exhausted", r
    # the 4th replay to the SAME normalized endpoint is refused by the cap
    r = S._replay(url)
    assert r.get("refused") == "endpoint-budget-exhausted"
    # a DIFFERENT endpoint is unaffected
    r2 = S._replay("https://x.test/api/Users/1")
    assert r2.get("refused") != "endpoint-budget-exhausted"


def test_replay_tool_cap_does_not_consume_budget_for_out_of_scope(monkeypatch):
    budget = _wire(monkeypatch, cap=3)
    r = S._replay("https://evil.test/x")       # out of scope -> engine refuses
    assert r.get("refused") == "out-of-scope"
    # out-of-scope attempt must NOT have spent the in-scope endpoint's budget
    assert budget.count(replay_mod.endpoint_budget_key("GET", "https://evil.test/x")) == 0


def test_probe_many_tool_refuses_over_per_endpoint_cap(monkeypatch):
    _wire(monkeypatch, cap=2)
    reqs = [{"url": f"https://x.test/rest/products/search?q={i}"} for i in range(5)]
    rows = S._probe_many(reqs)
    refused = [r for r in rows if r.get("refused") == "endpoint-budget-exhausted"]
    assert len(refused) == 3                    # 2 admitted, 3 capped
