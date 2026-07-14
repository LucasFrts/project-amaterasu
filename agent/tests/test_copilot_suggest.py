from amaterasu.agent import copilot


def _ep(method, path, url, params, in_scope=True):
    return {"method": method, "path": path, "url": url, "params": params,
            "in_scope": in_scope, "status": 200}


def test_suggest_deterministic_cards_for_in_scope_only():
    surface = [
        _ep("POST", "/api/orders/8", "https://h.test/api/orders/8", ["id"]),   # idor-ish, tier1
        _ep("GET", "/style.css", "https://h.test/style.css", []),              # static -> generic, dropped
        _ep("POST", "/api/pay", "https://evil.test/api/pay", ["amount"], in_scope=False),  # out, dropped
    ]
    cards = copilot.suggest(surface)
    assert cards and all(c["vuln_class"] != "generic" for c in cards)
    assert all("evil.test" not in c["url"] for c in cards)       # out-of-scope excluded
    assert cards[0]["impact_tier"] == 1                          # ranked impact-first


def test_suggest_llm_enrich_failopen_keeps_deterministic():
    surface = [_ep("POST", "/api/orders/8", "https://h.test/api/orders/8", ["id"])]

    class _BoomProvider:
        def complete(self, *a, **k):
            raise RuntimeError("llm down")

    cards = copilot.suggest(surface, provider=_BoomProvider(), query_fn=lambda *a, **k: [])
    assert len(cards) >= 1 and all(c["vuln_class"] != "generic" for c in cards)  # survived enrich failure, matrix returns 1+ classes per endpoint


def test_suggest_empty_surface_is_empty():
    assert copilot.suggest([]) == []
