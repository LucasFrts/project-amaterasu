from amaterasu.agent import crawl as C


# ── Task 1: normalization + key ──────────────────────────────────────────────

def test_normalize_path_collapses_ids():
    assert C.normalize_path("/api/user/12/orders/34") == "/api/user/:id/orders/:id"
    assert C.normalize_path("/u/ab12cd34-1234-5678-9abc-def012345678/x") == "/u/:id/x"
    assert C.normalize_path("/api/deadbeefcafebabe0123456789abcdef") == "/api/:id"
    assert C.normalize_path("/api/users") == "/api/users"          # word segment kept
    assert C.normalize_path("/") == "/"


def test_endpoint_key_dedups_by_method_template_params():
    a = {"method": "get", "path": "/api/user/12", "params": ["fields", "id"]}
    b = {"method": "GET", "path": "/api/user/99", "params": ["id", "fields"]}
    c = {"method": "POST", "path": "/api/user/12", "params": ["id"]}
    assert C.endpoint_key(a) == C.endpoint_key(b)                  # same template+params
    assert C.endpoint_key(a) != C.endpoint_key(c)                  # method differs


# ── Task 2: to_endpoint ──────────────────────────────────────────────────────

def test_to_endpoint_merges_query_and_body_keys():
    rec = {"method": "post", "url": "https://app.t.com/api/search?q=x&page=2",
           "resource": "xhr", "status": 200, "body_keys": ["filter", "q"]}
    ep = C.to_endpoint(rec)
    assert ep["method"] == "post" and ep["path"] == "/api/search"
    assert ep["params"] == ["filter", "page", "q"]        # query+body keys, deduped+sorted
    assert ep["resource"] == "xhr" and ep["status"] == 200
    assert "x" not in ep["params"]                        # values never stored


def test_to_endpoint_keeps_blank_valued_query_param():
    # A captured request to a reflective sink with an empty value (GET
    # /rest/products/search?q=) must keep `q` -- a present-but-empty query param
    # is still an injectable param. Dropping it (parse_qs default) silently starved
    # the matrix (and scanner_drive) of the xss lead on that param.
    rec = {"method": "get", "url": "https://app.t.com/rest/products/search?q=",
           "resource": "xhr", "status": 200}
    ep = C.to_endpoint(rec)
    assert ep["params"] == ["q"]


def test_to_endpoint_none_without_url():
    assert C.to_endpoint({"method": "get", "url": ""}) is None


# ── Task 3: harvest_endpoints ────────────────────────────────────────────────

def _in_scope(url):
    from urllib.parse import urlparse
    h = (urlparse(url).hostname or "").lower()
    return h == "t.com" or h.endswith(".t.com")


def test_harvest_scope_gates_and_dedups():
    records = [
        {"method": "GET", "url": "https://app.t.com/api/user/1", "resource": "xhr", "status": 200},
        {"method": "GET", "url": "https://app.t.com/api/user/2", "resource": "xhr", "status": 200},  # dup template
        {"method": "GET", "url": "https://evil.io/api/user/1", "resource": "xhr", "status": 200},     # out of scope
        {"method": "POST", "url": "https://app.t.com/api/user/1", "resource": "xhr", "status": 201},  # distinct method
    ]
    eps = C.harvest_endpoints(records, _in_scope)
    assert len(eps) == 2                                   # 2 t.com templates; evil.io dropped
    methods = sorted(e["method"] for e in eps)
    assert methods == ["GET", "POST"]
    assert all("evil.io" not in e["url"] for e in eps)


# ── Task 4: crawl_host ───────────────────────────────────────────────────────

def test_crawl_host_drives_and_harvests():
    calls = []

    def driver_fn(action, arg=None):
        calls.append((action, arg))
        if action == "navigate":
            return None
        if action == "records":
            return [
                {"method": "GET", "url": "https://app.t.com/api/me", "resource": "xhr", "status": 200},
                {"method": "GET", "url": "https://app.t.com/static/app.js", "resource": "script", "status": 200},
            ]
        if action == "routes":
            return ["https://app.t.com/account"]          # one same-origin link
        return None

    out = C.crawl_host("app.t.com", in_scope_fn=_in_scope, driver_fn=driver_fn, max_depth=1)
    assert out["host"] == "app.t.com"
    paths = {e["path"] for e in out["endpoints"]}
    assert "/api/me" in paths and "/static/app.js" in paths
    assert "https://app.t.com/account" in out["routes"]
    assert ("navigate", "https://app.t.com/account") in calls   # followed the in-scope route


def test_live_driver_maps_actions_to_mcp_calls():
    class FakeLive:
        def __init__(self):
            self.calls = []

        def call(self, name, args):
            self.calls.append((name, args))
            if name == "list_network_requests":
                return "reqid=2 GET https://app.t.com/api/me [200]\n"
            if name == "take_snapshot":
                return ('uid=1_3 link "Account" url="https://app.t.com/account"\n'
                        'uid=1_9 link "X" url="https://evil.io/x"\n')
            return ""

    live = FakeLive()
    d = C.live_driver(live, _in_scope)
    assert d("navigate", "https://app.t.com/") is None
    recs = d("records", None)
    assert recs[0]["url"] == "https://app.t.com/api/me" and recs[0]["method"] == "GET"
    assert d("routes", None) == ["https://app.t.com/account"]   # out-of-scope link dropped
    d("click", "1_3")
    assert ("navigate_page", {"url": "https://app.t.com/"}) in live.calls
    assert ("click", {"uid": "1_3"}) in live.calls
