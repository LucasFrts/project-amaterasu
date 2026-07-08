from amaterasu.agent import crawl, replay, session as session_mod
from amaterasu.agent.scope_gate import ScopeGate

A = {"name": "userA", "cookies": {"sid": "A"}, "headers": {}, "origin_apex": "x.test"}
B = {"name": "userB", "cookies": {"sid": "B"}, "headers": {}, "origin_apex": "x.test"}
INST_A = {"method": "GET", "url": "https://x.test/api/orders/8412", "headers": {},
          "body": None, "endpoint_key": "GET /api/orders/:id ()", "captured_as": "userA",
          "baseline_status": 200, "baseline_body": '{"id":8412,"owner":"alice"}'}
INST_B = {**INST_A, "url": "https://x.test/api/orders/5001", "captured_as": "userB",
          "baseline_body": '{"id":5001,"owner":"bob"}'}


def _persist(tmp_path):
    session_mod.save(tmp_path, A)
    session_mod.save(tmp_path, B)
    crawl.persist_instances(tmp_path, "userA", [INST_A])
    crawl.persist_instances(tmp_path, "userB", [INST_B])


def _broken_access_send():
    # any authenticated request returns A's order 8412; unauth denied
    def send_fn(method, url, headers, body):
        if "Cookie" in headers:
            return {"status": 200, "headers": {}, "body": '{"id":8412,"owner":"alice"}'}
        return {"status": 403, "headers": {}, "body": "no"}
    return send_fn


def test_sweep_emits_strong_idor_case(tmp_path):
    _persist(tmp_path)
    cases = replay.sweep(tmp_path, owner_ctx="userA", other_ctx="userB",
                         scope_gate=ScopeGate(["x.test"]), send_fn=_broken_access_send())
    idor = [c for c in cases if c["vuln_class"] == "idor"]
    assert idor and idor[0]["type"] == "replay_case"
    assert idor[0]["confidence"] == "strong" and idor[0]["replay_as"] == "cross"
    assert idor[0]["url"].endswith("/orders/8412")


def test_sweep_own_object_control_no_false_idor(tmp_path):
    # send_fn returns the REPLAYER's own object (B's 5001), not A's -> not IDOR
    session_mod.save(tmp_path, A); session_mod.save(tmp_path, B)
    crawl.persist_instances(tmp_path, "userA", [INST_A])
    crawl.persist_instances(tmp_path, "userB", [INST_B])

    def send_fn(method, url, headers, body):
        if "Cookie" in headers:
            return {"status": 200, "headers": {}, "body": '{"id":5001,"owner":"bob"}'}
        return {"status": 403, "headers": {}, "body": "no"}
    cases = replay.sweep(tmp_path, owner_ctx="userA", other_ctx="userB",
                         scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert [c for c in cases if c["vuln_class"] == "idor"] == []


def test_sweep_race_only_for_nonidempotent_with_burst(tmp_path):
    session_mod.save(tmp_path, A); session_mod.save(tmp_path, B)
    post = {**INST_A, "method": "POST", "url": "https://x.test/api/claim/8412",
            "endpoint_key": "POST /api/claim/:id ()"}
    crawl.persist_instances(tmp_path, "userA", [post])
    crawl.persist_instances(tmp_path, "userB", [])
    calls = []

    def burst_fn(instance):
        calls.append(instance["method"])
        return {"vuln_class": "race", "mode": "burst", "signal": True,
                "confidence": "strong", "why": "double-spend"}
    cases = replay.sweep(tmp_path, owner_ctx="userA", other_ctx="userB",
                         scope_gate=ScopeGate(["x.test"]), send_fn=_broken_access_send(),
                         confirm=True, burst_fn=burst_fn)
    assert calls == ["POST"]                                   # only the POST bursted
    assert any(c["vuln_class"] == "race" for c in cases)


def test_sweep_no_burst_without_confirm(tmp_path):
    session_mod.save(tmp_path, A); session_mod.save(tmp_path, B)
    post = {**INST_A, "method": "POST", "url": "https://x.test/api/claim/8412",
            "endpoint_key": "POST /api/claim/:id ()"}
    crawl.persist_instances(tmp_path, "userA", [post])
    crawl.persist_instances(tmp_path, "userB", [])
    called = []
    cases = replay.sweep(tmp_path, owner_ctx="userA", other_ctx="userB",
                         scope_gate=ScopeGate(["x.test"]), send_fn=_broken_access_send(),
                         confirm=False, burst_fn=lambda i: called.append(1))
    assert called == []                                        # confirm=False -> no burst


def test_cases_to_surface_shape():
    cases = [{"type": "replay_case", "vuln_class": "idor", "method": "GET",
              "url": "https://x.test/api/orders/8412", "ref": "8412",
              "confidence": "strong", "why": "B saw A's order"}]
    items = replay.cases_to_surface(cases, "x.test")
    assert len(items) == 1
    it = items[0]
    assert it["url"] == "https://x.test/api/orders/8412"
    assert it["host"] == "x.test" and it["param"] == "8412"
    assert it["vuln_class"] == "idor" and it["case"] == "replay_case"
    assert it["source"] == "replay" and it["auth_level"] == "authed"
    assert it["impact_tier"] == 1 and it["rank_boost"] == 3   # strong -> top boost


def test_cases_to_surface_weak_lower_boost():
    cases = [{"type": "replay_case", "vuln_class": "bac", "method": "GET",
              "url": "https://x.test/a/1", "ref": "1", "confidence": "weak", "why": ""}]
    assert replay.cases_to_surface(cases, "x.test")[0]["rank_boost"] == 1


def test_sweep_no_burst_for_idempotent_method(tmp_path):
    # GET is idempotent -> must NOT be bursted even with burst_fn + confirm=True.
    session_mod.save(tmp_path, A); session_mod.save(tmp_path, B)
    crawl.persist_instances(tmp_path, "userA", [INST_A])   # INST_A is a GET
    crawl.persist_instances(tmp_path, "userB", [])
    called = []
    replay.sweep(tmp_path, owner_ctx="userA", other_ctx="userB",
                 scope_gate=ScopeGate(["x.test"]), send_fn=_broken_access_send(),
                 confirm=True, burst_fn=lambda i: called.append(1))
    assert called == []                                    # idempotent -> no burst
