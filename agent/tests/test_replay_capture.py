from amaterasu.agent import crawl


def test_endpoint_key_str_is_stable_and_templated():
    ep = {"method": "get", "path": "/api/orders/8412", "params": ["id"]}
    assert crawl.endpoint_key_str(ep) == "GET /api/orders/:id (id)"


def test_is_object_scoped_true_on_id_path():
    ep = crawl.to_endpoint({"url": "https://x.test/api/orders/8412", "method": "GET"})
    assert crawl.is_object_scoped(ep) is True


def test_is_object_scoped_true_on_ref_param():
    ep = crawl.to_endpoint({"url": "https://x.test/api/get?order_id=5", "method": "GET"})
    assert crawl.is_object_scoped(ep) is True


def test_is_object_scoped_false_on_plain_page():
    ep = crawl.to_endpoint({"url": "https://x.test/about", "method": "GET"})
    assert crawl.is_object_scoped(ep) is False


def _detail(headers=None, body=None, resp_body=""):
    def fn(rec):
        return {"headers": headers or {}, "body": body, "resp_body": resp_body}
    return fn


def test_to_instance_strips_identity_headers_keeps_real_url():
    rec = {"url": "https://x.test/api/orders/8412", "method": "GET", "status": 200}
    detail = _detail(headers={"Cookie": "sid=A", "Authorization": "Bearer A",
                              "Accept": "application/json"},
                     resp_body='{"id":8412,"owner":"A"}')
    inst = crawl.to_instance(rec, captured_as="userA", detail_fn=detail)
    assert inst["url"] == "https://x.test/api/orders/8412"      # real id kept
    assert "Cookie" not in inst["headers"]                       # identity stripped
    assert "Authorization" not in inst["headers"]
    assert inst["headers"]["Accept"] == "application/json"       # neutral kept
    assert inst["captured_as"] == "userA"
    assert inst["baseline_status"] == 200
    assert inst["baseline_len"] == len('{"id":8412,"owner":"A"}')
    assert inst["baseline_body"] == '{"id":8412,"owner":"A"}'
    assert inst["endpoint_key"] == "GET /api/orders/:id ()"


def test_to_instance_none_on_plain_page():
    rec = {"url": "https://x.test/about", "method": "GET", "status": 200}
    assert crawl.to_instance(rec, captured_as="userA") is None


def test_to_instance_fail_open_on_detail_error():
    def boom(rec):
        raise RuntimeError("browser gone")
    rec = {"url": "https://x.test/api/orders/8412", "method": "GET", "status": 200}
    inst = crawl.to_instance(rec, captured_as="userA", detail_fn=boom)
    assert inst is not None and inst["headers"] == {} and inst["baseline_len"] == 0


def test_harvest_instances_scopes_dedups_caps():
    recs = [
        {"url": "https://x.test/api/orders/1", "method": "GET", "status": 200},
        {"url": "https://x.test/api/orders/2", "method": "GET", "status": 200},  # same key -> dedup
        {"url": "https://evil.test/api/orders/9", "method": "GET", "status": 200},  # out of scope
        {"url": "https://x.test/about", "method": "GET", "status": 200},          # not object-scoped
        {"url": "https://x.test/api/users/7", "method": "GET", "status": 200},
    ]
    in_scope = lambda u: "x.test" in u
    out = crawl.harvest_instances(recs, in_scope, captured_as="userA")
    keys = {i["endpoint_key"] for i in out}
    assert keys == {"GET /api/orders/:id ()", "GET /api/users/:id ()"}
    assert len(out) == 2


def test_harvest_instances_respects_cap():
    # distinct param NAME per record -> distinct endpoint_key, so dedup won't
    # collapse them and the cap is what bites.
    recs = [{"url": f"https://x.test/api/orders/{n}?p{n}=1", "method": "GET",
             "status": 200} for n in range(10)]
    out = crawl.harvest_instances(recs, lambda u: True, captured_as="userA", cap=3)
    assert len(out) == 3


def test_persist_and_load_roundtrip(tmp_path):
    instances = [{
        "method": "GET", "url": "https://x.test/api/orders/8412",
        "headers": {"Accept": "application/json"}, "body": None,
        "endpoint_key": "GET /api/orders/:id ()", "captured_as": "userA",
        "baseline_status": 200, "baseline_len": 5, "baseline_body": "hello",
    }]
    p = crawl.persist_instances(tmp_path, "userA", instances)
    assert p.exists() and p.name == "instances.jsonl"

    loaded = crawl.load_instances(tmp_path, "userA")
    assert len(loaded) == 1
    row = loaded[0]
    assert row["url"] == "https://x.test/api/orders/8412"
    assert "baseline_body" not in row                 # body offloaded to disk
    from pathlib import Path
    assert Path(row["baseline_body_ref"]).read_text() == "hello"


def test_load_instances_absent_returns_empty(tmp_path):
    assert crawl.load_instances(tmp_path, "nobody") == []


def test_instances_to_endpoints_inverts_endpoint_key():
    instances = [{
        "method": "GET", "url": "https://x.test/api/orders/8412",
        "endpoint_key": "GET /api/orders/:id (id)", "captured_as": "userA",
    }]
    eps = crawl.instances_to_endpoints(instances)
    assert eps == [{"method": "GET", "path": "/api/orders/:id",
                    "url": "https://x.test/api/orders/8412", "params": ["id"]}]


def test_instances_to_endpoints_no_params_and_skips_malformed():
    instances = [
        {"method": "GET", "url": "https://x.test/about",
         "endpoint_key": "GET /about ()"},
        {"method": "GET", "url": "https://x.test/bad", "endpoint_key": ""},
        {"method": "GET", "url": "https://x.test/missing"},
    ]
    eps = crawl.instances_to_endpoints(instances)
    assert eps == [{"method": "GET", "path": "/about",
                    "url": "https://x.test/about", "params": []}]


def test_instances_to_endpoints_roundtrips_through_capture(tmp_path):
    # end-to-end: to_instance -> persist -> load -> instances_to_endpoints
    # recovers the shape endpoints_to_surface expects.
    rec = {"url": "https://x.test/api/orders/8412", "method": "GET", "status": 200}
    inst = crawl.to_instance(rec, captured_as="userA")
    crawl.persist_instances(tmp_path, "userA", [inst])
    loaded = crawl.load_instances(tmp_path, "userA")
    eps = crawl.instances_to_endpoints(loaded)
    assert eps == [{"method": "GET", "path": "/api/orders/:id",
                    "url": "https://x.test/api/orders/8412", "params": []}]


def _fake_driver(records, routes=None):
    routes = routes or []
    served = {"routes": routes}

    def driver(action, arg):
        if action == "records":
            return records
        if action == "routes":
            served_routes, served["routes"] = served["routes"], []
            return served_routes
        return None
    return driver


def test_crawl_host_returns_records():
    recs = [{"url": "https://x.test/api/orders/1", "method": "GET", "status": 200}]
    res = crawl.crawl_host("x.test", in_scope_fn=lambda u: True,
                           driver_fn=_fake_driver(recs), max_depth=0)
    assert res["records"] == recs


def test_capture_contexts_persists_per_context(tmp_path):
    recs_a = [{"url": "https://x.test/api/orders/1", "method": "GET", "status": 200}]
    recs_b = [{"url": "https://x.test/api/orders/2", "method": "GET", "status": 200}]
    drivers = {"userA": _fake_driver(recs_a), "userB": _fake_driver(recs_b)}

    out = crawl.capture_contexts(
        "x.test", apex_dir=tmp_path, in_scope_fn=lambda u: "x.test" in u,
        contexts=["userA", "userB"],
        driver_factory=lambda ctx: drivers[ctx], max_depth=0)

    assert set(out) == {"userA", "userB"}
    a = crawl.load_instances(tmp_path, "userA")
    b = crawl.load_instances(tmp_path, "userB")
    assert len(a) == 1 and a[0]["captured_as"] == "userA"
    assert len(b) == 1 and b[0]["captured_as"] == "userB"
    assert a[0]["url"].endswith("/orders/1") and b[0]["url"].endswith("/orders/2")


def test_capture_contexts_fail_open_skips_broken_context(tmp_path):
    recs_b = [{"url": "https://x.test/api/orders/2", "method": "GET", "status": 200}]

    def driver_factory(ctx):
        if ctx == "userA":
            raise RuntimeError("browser launch failed")
        return _fake_driver(recs_b)

    out = crawl.capture_contexts(
        "x.test", apex_dir=tmp_path, in_scope_fn=lambda u: "x.test" in u,
        contexts=["userA", "userB"], driver_factory=driver_factory, max_depth=0)

    assert set(out) == {"userB"}                       # broken userA skipped
    assert crawl.load_instances(tmp_path, "userB")     # userB still persisted
    assert crawl.load_instances(tmp_path, "userA") == []


def test_persist_distinct_endpoint_keys_no_body_collision(tmp_path):
    # same (method,url), different body-param names -> distinct endpoint_key ->
    # must NOT share one body file (baseline-overwrite bug).
    from pathlib import Path
    insts = [
        {"method": "POST", "url": "https://x.test/api/orders/5", "headers": {},
         "body": None, "endpoint_key": "POST /api/orders/:id (a)",
         "captured_as": "userA", "baseline_status": 200, "baseline_len": 2,
         "baseline_body": "AA"},
        {"method": "POST", "url": "https://x.test/api/orders/5", "headers": {},
         "body": None, "endpoint_key": "POST /api/orders/:id (b)",
         "captured_as": "userA", "baseline_status": 200, "baseline_len": 2,
         "baseline_body": "BB"},
    ]
    crawl.persist_instances(tmp_path, "userA", insts)
    loaded = crawl.load_instances(tmp_path, "userA")
    refs = {r["endpoint_key"]: Path(r["baseline_body_ref"]).read_text() for r in loaded}
    assert refs["POST /api/orders/:id (a)"] == "AA"
    assert refs["POST /api/orders/:id (b)"] == "BB"   # not clobbered


def test_redact_query_creds_redacts_secrets_keeps_refs():
    u = "https://x.test/api/orders/5?access_token=SEKRET&id=5&ref=abc"
    out = crawl._redact_query_creds(u)
    assert "SEKRET" not in out
    assert "access_token=%3Credacted%3E" in out or "access_token=<redacted>" in out
    assert "id=5" in out and "ref=abc" in out          # object refs kept


def test_to_instance_strips_extra_auth_header():
    rec = {"url": "https://x.test/api/orders/8412", "method": "GET", "status": 200}
    detail = _detail(headers={"X-Tenant-Token": "T", "Accept": "application/json"})
    inst = crawl.to_instance(rec, captured_as="userA", detail_fn=detail,
                             extra_strip={"X-Tenant-Token"})
    assert "X-Tenant-Token" not in inst["headers"]
    assert inst["headers"]["Accept"] == "application/json"


def test_to_instance_redacts_query_cred_in_stored_url():
    rec = {"url": "https://x.test/api/orders/8412?sig=DEADBEEF", "method": "GET",
           "status": 200}
    inst = crawl.to_instance(rec, captured_as="userA")
    assert "DEADBEEF" not in inst["url"]


def test_redact_query_creds_value_shape():
    keep = "https://x.test/a?ref=550e8400-e29b-41d4-a716-446655440000&id=5"
    assert crawl._redact_query_creds(keep) == keep          # UUID ref + short id kept
    secret = "https://x.test/a?bearer=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcDEF"
    assert "eyJhbGci" not in crawl._redact_query_creds(secret)  # long opaque token redacted
