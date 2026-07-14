from amaterasu.agent import crawl as C
from amaterasu.agent.crawl import endpoints_to_surface
from amaterasu.agent.rank import rank_surface


def _ep(method="GET", path="/x", params=None, resource="xhr", url=None):
    return {"method": method, "path": path, "params": params or [],
            "resource": resource, "status": 200,
            "url": url or ("https://app.t.com" + path)}


def test_endpoints_to_surface_search_param_emits_xss_and_sqli():
    eps = [{"url": "https://h.test/search?q=x", "path": "/search",
            "method": "GET", "params": ["q"], "resource": "document"}]
    surf = endpoints_to_surface(eps, "h.test")
    got = {(s["param"], s["vuln_class"]) for s in surf}
    assert ("q", "xss") in got
    assert ("q", "sqli") in got
    assert all(s["case"] == "authed-endpoint" and s["source"] == "crawl" for s in surf)


# ── Task 2: endpoints_to_surface ─────────────────────────────────────────────

def test_endpoints_to_surface_one_item_per_class_param():
    eps = [_ep(method="POST", path="/api/order/1", params=["id", "note"])]
    items = C.endpoints_to_surface(eps, "app.t.com")
    # One item per (class, param) combination via the shared matrix
    params = {i["param"] for i in items}
    assert "id" in params and "note" in params  # At minimum, both params present
    for i in items:
        assert i["host"] == "app.t.com" and i["case"] == "authed-endpoint"
        assert i["source"] == "crawl"


def test_endpoints_to_surface_bare_when_no_params():
    items = C.endpoints_to_surface([_ep(path="/account", params=[])], "app.t.com")
    assert len(items) == 1 and items[0]["param"] == ""


# ── Task 3: rank_surface secondary sort ──────────────────────────────────────

def test_rank_surface_boost_orders_within_tier():
    surf = [
        {"url": "a", "impact_tier": 2, "rank_boost": 0},
        {"url": "b", "impact_tier": 2, "rank_boost": 2},
        {"url": "c", "impact_tier": 1, "rank_boost": 0},
    ]
    order = [s["url"] for s in rank_surface(surf)]
    assert order == ["c", "b", "a"]        # tier1 first; within tier2, higher boost first


def test_rank_surface_backcompat_no_boost():
    surf = [{"url": "x", "impact_tier": 3}, {"url": "y", "impact_tier": 1}]
    assert [s["url"] for s in rank_surface(surf)] == ["y", "x"]
