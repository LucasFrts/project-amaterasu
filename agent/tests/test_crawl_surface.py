from amaterasu.agent import crawl as C
from amaterasu.agent.rank import rank_surface


def _ep(method="GET", path="/x", params=None, resource="xhr", url=None):
    return {"method": method, "path": path, "params": params or [],
            "resource": resource, "status": 200,
            "url": url or ("https://app.t.com" + path)}


# ── Task 1: classify_endpoint ────────────────────────────────────────────────

def test_classify_state_changing_id_is_idor_top():
    c = C.classify_endpoint(_ep(method="POST", path="/api/order/12", params=["id"]))
    assert c["vuln_class"] == "idor" and c["impact_tier"] == 1 and c["rank_boost"] >= 2


def test_classify_auth_path():
    c = C.classify_endpoint(_ep(path="/account/password/reset", params=[]))
    assert c["vuln_class"] == "auth-bypass" and c["impact_tier"] == 1


def test_classify_redirect_param():
    c = C.classify_endpoint(_ep(path="/go", params=["redirect_uri"]))
    assert c["vuln_class"] == "open-redirect" and c["impact_tier"] == 2


def test_classify_reflect_param():
    c = C.classify_endpoint(_ep(path="/search", params=["q"]))
    assert c["vuln_class"] == "xss" and c["impact_tier"] == 2


def test_classify_static_is_floor():
    c = C.classify_endpoint(_ep(path="/static/app.js", params=[], resource="script"))
    assert c["impact_tier"] >= 4 and c["rank_boost"] == 0


def test_classify_generic_default():
    c = C.classify_endpoint(_ep(path="/about", params=[]))
    assert c["vuln_class"] == "generic" and c["impact_tier"] == 3


# ── Task 2: endpoints_to_surface ─────────────────────────────────────────────

def test_endpoints_to_surface_one_item_per_param():
    eps = [_ep(method="POST", path="/api/order/1", params=["id", "note"])]
    items = C.endpoints_to_surface(eps, "app.t.com")
    assert {i["param"] for i in items} == {"id", "note"}
    for i in items:
        assert i["host"] == "app.t.com" and i["case"] == "authed-endpoint"
        assert i["source"] == "crawl" and i["vuln_class"] == "idor"
        assert i["impact_tier"] == 1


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
