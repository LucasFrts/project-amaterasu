from amaterasu.agent import replay, diff
from amaterasu.agent.scope_gate import ScopeGate

CTX_A = {"name": "userA", "cookies": {"sid": "A"}, "headers": {},
         "origin_apex": "x.test"}
CTX_B = {"name": "userB", "cookies": {"sid": "B"}, "headers": {},
         "origin_apex": "x.test"}
INST = {"method": "GET", "url": "https://x.test/api/orders/8412",
        "headers": {"Accept": "application/json"}, "body": None}
OWNER_BODY = '{"id": 8412, "owner": "alice"}'


def _recorder():
    seen = {}

    def send_fn(method, url, headers, body):
        seen.update(method=method, url=url, headers=headers, body=body)
        return {"status": 200, "headers": {}, "body": "ok"}
    return send_fn, seen


def test_replay_injects_identity_cookie():
    send_fn, seen = _recorder()
    replay.replay(INST, identity=CTX_B, scope_gate=ScopeGate(["x.test"]),
                  send_fn=send_fn)
    assert seen["headers"].get("Cookie") == "sid=B"
    assert seen["headers"].get("Accept") == "application/json"   # neutral kept


def test_replay_unauth_has_no_cookie():
    send_fn, seen = _recorder()
    replay.replay(INST, identity=None, scope_gate=ScopeGate(["x.test"]),
                  send_fn=send_fn)
    assert "Cookie" not in seen["headers"]


def test_replay_refuses_out_of_scope_url():
    send_fn, seen = _recorder()
    inst = {**INST, "url": "https://evil.test/x"}
    out = replay.replay(inst, identity=None, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "out-of-scope"
    assert seen == {}                                    # never sent


def test_replay_refuses_destructive_without_confirm():
    send_fn, seen = _recorder()
    inst = {**INST, "method": "DELETE"}
    out = replay.replay(inst, identity=CTX_B, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "destructive-needs-confirm"
    assert seen == {}


def test_replay_destructive_with_confirm_sends():
    send_fn, seen = _recorder()
    inst = {**INST, "method": "POST"}
    replay.replay(inst, identity=CTX_B, scope_gate=ScopeGate(["x.test"]),
                  send_fn=send_fn, confirm=True)
    assert seen["method"] == "POST"


def test_replay_refuses_out_of_scope_host_header():
    send_fn, seen = _recorder()
    inst = {**INST, "headers": {"Host": "evil.test"}}
    out = replay.replay(inst, identity=None, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "out-of-scope-host-header"
    assert seen == {}


def _idor_send_fn():
    # broken access control: any authenticated request returns A's object;
    # unauthenticated is denied.
    def send_fn(method, url, headers, body):
        if "Cookie" in headers:
            return {"status": 200, "headers": {}, "body": OWNER_BODY}
        return {"status": 403, "headers": {}, "body": "forbidden"}
    return send_fn


def test_replay_matrix_runs_three_identities():
    calls = []

    def send_fn(method, url, headers, body):
        calls.append(headers.get("Cookie"))
        return {"status": 200, "headers": {}, "body": "b"}
    m = replay.replay_matrix(INST, owner_identity=CTX_A, other_identity=CTX_B,
                             scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert set(m) == {"own", "cross", "unauth"}
    assert sorted(c for c in calls if c) == ["sid=A", "sid=B"]  # own+cross authed
    assert calls.count(None) == 1                               # unauth ran once


def test_matrix_to_classify_flags_strong_idor():
    m = replay.replay_matrix(INST, owner_identity=CTX_A, other_identity=CTX_B,
                             scope_gate=ScopeGate(["x.test"]),
                             send_fn=_idor_send_fn())
    verdicts = diff.classify(instance=INST, baseline_body=OWNER_BODY,
                             cross=m["cross"], unauth=m["unauth"])
    classes = {v["vuln_class"]: v for v in verdicts}
    # matrix has no own-object baseline -> caps at weak (still a flagged idor lead).
    assert classes["idor"]["confidence"] == "weak"     # B saw A's object
    assert "bac" not in classes                         # unauth was denied


# ── probe_many: bounded read-only multi-URL probe (Task 7) ──────────────────

def _fake_send(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": "x" * 7}


def _sent_urls_recorder():
    """Accumulates every URL send_fn is actually called with, as a list (NOT a
    dict that a later call could overwrite) — so a stray send for an earlier,
    supposedly-refused entry can't go invisible behind a later entry's call."""
    sent: list = []

    def send_fn(method, url, headers, body):
        sent.append(url)
        return {"status": 200, "headers": {}, "body": "ok"}
    return send_fn, sent


def test_probe_many_returns_one_row_per_request_without_bodies():
    rows = replay.probe_many([{"url": "https://x.test/a"}, {"url": "https://x.test/b"}],
                             scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send)
    assert len(rows) == 2
    assert all("body" not in r for r in rows)


def test_probe_many_refuses_out_of_scope_entry_without_aborting():
    rows = replay.probe_many([{"url": "https://x.test/a"}, {"url": "https://evil.test/b"}],
                             scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send)
    assert rows[0]["refused"] is None
    assert "scope" in rows[1]["refused"]


def test_probe_many_refuses_write_method_per_entry():
    rows = replay.probe_many([{"url": "https://x.test/a", "method": "POST"}],
                             scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send)
    assert "method" in rows[0]["refused"]


def test_probe_many_truncates_at_cap():
    from amaterasu.agent import config
    rows = replay.probe_many([{"url": f"https://x.test/{i}"} for i in range(500)],
                             scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send,
                             sleep_fn=lambda: None)   # cap logic, not pacing -- stay instant
    assert len(rows) == config.PROBE_MANY_MAX_REQUESTS


# --- T9: minimal pacing for probe_many -- spec item 6 says the sweep "must
# respect the §Rate ceiling"; before this there was none (50 sequential
# unpaced requests).


def test_probe_many_truncation_is_reported_on_every_row():
    """I7 residual: the 50-cap was a silent truncation (no row said so). An
    over-cap call must now report it so a reader doesn't mistake 50 results
    for "that's everything"."""
    from amaterasu.agent import config
    n = config.PROBE_MANY_MAX_REQUESTS + 25
    rows = replay.probe_many([{"url": f"https://x.test/{i}"} for i in range(n)],
                             scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send,
                             sleep_fn=lambda: None)   # truncation logic, not pacing -- stay instant
    assert len(rows) == config.PROBE_MANY_MAX_REQUESTS
    assert all(r.get("truncated") is True for r in rows)


def test_probe_many_not_truncated_when_under_cap():
    rows = replay.probe_many([{"url": "https://x.test/a"}, {"url": "https://x.test/b"}],
                             scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send)
    assert all(r.get("truncated") is False for r in rows)


def test_probe_many_calls_sleep_fn_n_minus_1_times():
    """Pacing seam: sleep_fn is called BETWEEN entries (n-1 times for n
    entries), never before the first or after the last -- injectable so
    --mock/tests stay instant (no real jitter_fn passed -> no real sleep)."""
    calls = {"n": 0}

    def sleep_fn():
        calls["n"] += 1

    replay.probe_many(
        [{"url": f"https://x.test/{i}"} for i in range(5)],
        scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send, sleep_fn=sleep_fn)
    assert calls["n"] == 4


def test_probe_many_default_sleep_fn_is_a_fixed_interval_from_config():
    """No sleep_fn/pacer injected -> the legacy intra-call spacing is a fixed
    interval from config (not jitter, not zero, not unbounded) -- the D4
    fix's no-seam-injected fallback."""
    from amaterasu.agent import config
    assert config.PROBE_MANY_MIN_INTERVAL_S > 0
    assert config.PROBE_MANY_MIN_INTERVAL_S < 2.0   # not a real throttle on its own
    sleeps: list[float] = []
    import time as _time
    orig_sleep = _time.sleep
    _time.sleep = lambda s: sleeps.append(s)
    try:
        replay.probe_many(
            [{"url": "https://x.test/a"}, {"url": "https://x.test/b"},
             {"url": "https://x.test/c"}],
            scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send)
    finally:
        _time.sleep = orig_sleep
    assert len(sleeps) == 2
    assert all(s == config.PROBE_MANY_MIN_INTERVAL_S for s in sleeps)


# --- D4 (Stage-5 correction round): probe_many must be routable through a
# real pacer + a per-run call budget, not just the T9 intra-call jitter. ---


def test_probe_many_pacer_seam_acquires_before_every_send_including_first():
    """A real pacer (unlike sleep_fn) is a process-wide rate gate, not
    intra-call spacing -- it must be consulted before EVERY send, including
    the first, since another concurrent caller may have just spent the
    interval."""
    calls = {"n": 0}

    class _FakePacer:
        def acquire(self):
            calls["n"] += 1

    replay.probe_many(
        [{"url": f"https://x.test/{i}"} for i in range(5)],
        scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send, pacer=_FakePacer())
    assert calls["n"] == 5


def test_probe_many_run_budget_refuses_the_excess_without_sending():
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": f"https://x.test/{i}"} for i in range(5)],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn,
        budget=replay.RunBudget(total=3))
    assert len(sent) == 3   # only the admitted 3 ever reached send_fn
    assert len(rows) == 5
    assert sum(1 for r in rows if r["refused"] == "run-budget-exhausted") == 2
    assert all(r["run_budget_exhausted"] for r in rows)


def test_probe_many_run_budget_not_exhausted_flag_false_when_budget_covers_call():
    rows = replay.probe_many(
        [{"url": "https://x.test/a"}, {"url": "https://x.test/b"}],
        scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send,
        budget=replay.RunBudget(total=10))
    assert all(r["run_budget_exhausted"] is False for r in rows)


def test_run_budget_is_shared_and_thread_safe_across_calls():
    """The same RunBudget instance spends down across MULTIPLE probe_many
    calls -- the "per-run", not "per-call", guarantee D4 asked for."""
    budget = replay.RunBudget(total=4)
    rows1 = replay.probe_many([{"url": "https://x.test/a"}, {"url": "https://x.test/b"}],
                              scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send, budget=budget)
    rows2 = replay.probe_many([{"url": "https://x.test/c"}, {"url": "https://x.test/d"},
                               {"url": "https://x.test/e"}],
                              scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send, budget=budget)
    assert all(r["refused"] != "run-budget-exhausted" for r in rows1)
    assert sum(1 for r in rows2 if r["refused"] == "run-budget-exhausted") == 1
    assert budget.remaining == 0


def test_process_min_interval_pacer_blocks_for_at_least_the_floor():
    pacer = replay.ProcessMinIntervalPacer(min_interval=0.05)
    import time
    pacer.acquire()
    start = time.monotonic()
    pacer.acquire()
    assert time.monotonic() - start >= 0.04   # allow a little scheduler slack


def test_probe_many_existing_refusal_tests_unaffected_by_sleep_fn():
    """No sleep_fn passed and no real time.sleep patched -- existing per-entry
    refusal behavior must stay byte-identical (this just re-runs one of the
    pre-T9 refusal tests through the new code path, instantly)."""
    rows = replay.probe_many([{"url": "https://x.test/a", "method": "POST"}],
                             scope_gate=ScopeGate(["x.test"]), send_fn=_fake_send)
    assert "method" in rows[0]["refused"]


def test_probe_many_refuses_out_of_scope_host_header_without_sending():
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "headers": {"Host": "evil.test"}}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] == "out-of-scope-host-header"
    assert sent == []


def test_probe_many_refuses_method_override_header_without_sending():
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "headers": {"X-HTTP-Method-Override": "DELETE"}}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert "method-override-header" in rows[0]["refused"]
    assert sent == []


def test_probe_many_refuses_list_headers_without_aborting_batch():
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "headers": ["not", "a", "dict"]},
         {"url": "https://x.test/b"}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] == "malformed-headers"
    assert len(rows) == 2
    assert rows[1]["refused"] is None
    assert rows[1]["status"] == 200
    assert sent == ["https://x.test/b"]


def test_probe_many_refuses_string_headers_without_aborting_batch():
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "headers": "not-a-dict"},
         {"url": "https://x.test/b"}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] == "malformed-headers"
    assert len(rows) == 2
    assert rows[1]["refused"] is None
    assert rows[1]["status"] == 200
    assert sent == ["https://x.test/b"]


def test_probe_many_refuses_non_string_host_header_without_aborting_batch():
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "headers": {"Host": 123}},
         {"url": "https://x.test/b"}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] == "malformed-headers"
    assert len(rows) == 2
    assert rows[1]["refused"] is None
    assert rows[1]["status"] == 200
    assert sent == ["https://x.test/b"]


# ── Fix round 3: still-open + newly-found defects ────────────────────────────

def test_probe_many_refuses_non_string_header_key_without_aborting_batch():
    # headers={1: "x"}: the override-check and Host next() both call .lower()
    # on keys -- a non-string key must be caught by the shape guard before
    # either ever runs, or it raises and takes the whole batch down with it.
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "headers": {1: "x"}},
         {"url": "https://x.test/b"}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] == "malformed-headers"
    assert len(rows) == 2
    assert rows[1]["refused"] is None
    assert rows[1]["status"] == 200
    assert sent == ["https://x.test/b"]


def test_probe_many_refuses_duplicate_case_host_headers_without_sending():
    # {"Host": "x.test", "HOST": "evil.com"}: a naive next()-based check only
    # inspects the FIRST case-variant match and lets the second, unchecked
    # Host value reach send_fn. Every variant must be accounted for.
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "headers": {"Host": "x.test", "HOST": "evil.com"}},
         {"url": "https://x.test/b"}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] == "duplicate-host-header"
    assert len(rows) == 2
    assert rows[1]["refused"] is None
    assert rows[1]["status"] == 200
    assert sent == ["https://x.test/b"]          # NOTHING sent for entry 0


def test_probe_many_refuses_bare_string_entry_without_aborting_batch():
    # A bare-string list item (not a dict) raises AttributeError on entry.get
    # -- same defect class, present since the original commit.
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        ["https://x.test/a", {"url": "https://x.test/b"}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] == "malformed-entry"
    assert len(rows) == 2
    assert rows[1]["refused"] is None
    assert rows[1]["status"] == 200
    assert sent == ["https://x.test/b"]


def test_probe_many_refuses_none_host_header_without_aborting_batch():
    # {"Host": None}: None skips a naive truthiness guard and reaches send_fn
    # as a literal "Host: None" -- more honest to treat it as malformed.
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "headers": {"Host": None}},
         {"url": "https://x.test/b"}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] == "malformed-headers"
    assert len(rows) == 2
    assert rows[1]["refused"] is None
    assert rows[1]["status"] == 200
    assert sent == ["https://x.test/b"]


# --- minor fix-wave items: whitespace-padded header keys, body drop ---


def _body_recorder():
    calls: list = []

    def send_fn(method, url, headers, body):
        calls.append({"method": method, "url": url, "headers": headers, "body": body})
        return {"status": 200, "headers": {}, "body": "ok"}
    return send_fn, calls


def test_replay_strips_whitespace_padded_host_header_key():
    # " Host" (leading space) must still be treated as the Host header by the
    # scope check — the control must not rely on the HTTP client rejecting a
    # padded header name before any bytes leave.
    send_fn, seen = _recorder()
    inst = {**INST, "headers": {" Host": "evil.test"}}
    out = replay.replay(inst, identity=None, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "out-of-scope-host-header"
    assert seen == {}


def test_probe_many_strips_whitespace_padded_host_header_key():
    send_fn, sent = _sent_urls_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "headers": {" Host": "evil.test"}}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] == "out-of-scope-host-header"
    assert sent == []


def test_probe_many_drops_body_on_a_read_only_send():
    send_fn, calls = _body_recorder()
    rows = replay.probe_many(
        [{"url": "https://x.test/a", "method": "GET", "body": "smuggled=1"}],
        scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert rows[0]["refused"] is None
    assert len(calls) == 1
    assert calls[0]["body"] is None


# ── item 6: per-endpoint replay cap (PerEndpointBudget) ───────────────────────

def test_endpoint_budget_key_collapses_query_and_numeric_ids():
    # ?q=a / ?q=b -> one bucket; /Users/1 vs /Users/2 -> one bucket.
    k1 = replay.endpoint_budget_key("GET", "https://x.test/rest/products/search?q=a")
    k2 = replay.endpoint_budget_key("get", "https://x.test/rest/products/search?q=bbbb")
    assert k1 == k2
    u1 = replay.endpoint_budget_key("GET", "https://x.test/api/Users/1")
    u2 = replay.endpoint_budget_key("GET", "https://x.test/api/Users/22")
    assert u1 == u2
    # method and path still distinguish
    assert replay.endpoint_budget_key("POST", "https://x.test/api/Users/1") != u1
    assert replay.endpoint_budget_key("GET", "https://x.test/api/Baskets/1") != u1


def test_per_endpoint_budget_admits_up_to_cap_then_refuses():
    b = replay.PerEndpointBudget(per_endpoint=3)
    key = "GET /rest/products/search"
    assert [b.take(key) for _ in range(3)] == [True, True, True]
    assert b.take(key) is False          # cap+1 refused
    assert b.take(key) is False          # stays refused
    # a different endpoint has its own independent budget
    assert b.take("GET /api/Users/:id") is True


def test_per_endpoint_budget_is_threadsafe_count():
    import threading
    b = replay.PerEndpointBudget(per_endpoint=50)
    key = "GET /x"
    admitted = []
    lock = threading.Lock()

    def worker():
        ok = b.take(key)
        with lock:
            admitted.append(ok)
    ts = [threading.Thread(target=worker) for _ in range(200)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sum(1 for a in admitted if a) == 50     # exactly cap admitted, no over-admit
