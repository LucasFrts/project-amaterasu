from amaterasu.agent.battery import executor as ex
from amaterasu.agent.battery.loader import match_templates
from amaterasu.agent.battery.schema import Match, OracleSpec, Send, Template


def _fake_send(calls, *, reflect_script=False, refused=None):
    def send_fn(method, url, headers, body):
        calls.append((method, url, headers, body))
        if refused:
            return {"status": 0, "headers": {}, "body": "", "refused": refused}
        body_out = f"<div><script>{url}</script></div>" if reflect_script else "<div>ok</div>"
        return {"status": 200, "headers": {}, "body": body_out}
    return send_fn


def test_run_strong_reflection_stops_variants():
    t = Template(
        id="xss-refl", vuln_class="xss",
        match=Match(tech_sig=["*"], param_profile=["q"]),
        send=Send(method="GET", inject_at="param", payload="'\"></x{{marker}}>"),
        oracle=OracleSpec(type="reflection", marker="{{rand_marker}}"),
        tier="strong",
    )
    eps = [{"method": "GET", "path": "/s", "params": ["q"], "url": "http://h/s"}]
    matched = match_templates([t], host_tech={}, endpoints=eps)
    scenarios = ex.to_scenarios(matched, base_url="http://h")
    assert len(scenarios) >= 2  # mutate produced variants

    calls = []
    results = ex.run(scenarios, send_fn=_fake_send(calls, reflect_script=True),
                     in_scope=["h"], max_scenarios=50)
    strong = [r for r in results if r["oracle"].tier == "strong"]
    assert strong and strong[0]["vuln_class"] == "xss"
    # baseline (1) + first variant primary (1); remaining variants skipped after strong
    assert len(calls) == 2


def test_refused_send_records_and_continues():
    sc = ex.Scenario(template_id="t", vuln_class="xss", tier="weak", method="GET",
                     url="http://h/a", inject_at="param", param="q", payload="x",
                     oracle=OracleSpec(type="reflection", marker="zz"), marker="zz")
    calls = []
    results = ex.run([sc], send_fn=_fake_send(calls, refused="egress-leak"),
                     in_scope=["h"], max_scenarios=10)
    assert len(results) == 1
    assert results[0]["refused"] == "egress-leak"


def test_destructive_scenario_gated_out():
    sc = ex.Scenario(template_id="t", vuln_class="sqli", tier="weak", method="GET",
                     url="http://h/a", inject_at="param", param="id",
                     payload="' ; DROP TABLE users; --",
                     oracle=OracleSpec(type="sql-error"), marker=None)
    calls = []
    results = ex.run([sc], send_fn=_fake_send(calls), in_scope=["h"], max_scenarios=10)
    assert calls == []  # never sent
    assert results[0]["refused"] == "payload-gate"


def test_confirm_payload_is_gated():
    # a destructive CONFIRM payload must never reach send_fn (payload_gate on
    # every library send, not just the primary)
    sc = ex.Scenario(template_id="t", vuln_class="sqli", tier="weak", method="GET",
                     url="http://h/a", inject_at="param", param="id", payload="1",
                     oracle=OracleSpec(type="diff", expect="x",
                                       confirm=[{"payload": "'; DROP TABLE t; --", "expect": "y"}]),
                     marker=None)
    calls = []
    ex.run([sc], send_fn=_fake_send(calls), in_scope=["h"], max_scenarios=10)
    # diff fetches a baseline + primary; the destructive confirm is gated out
    assert len(calls) == 2


def test_out_of_scope_host_header_dropped():
    sc = ex.Scenario(template_id="t", vuln_class="host-header", tier="weak", method="GET",
                     url="http://good.example/", inject_at="header", header_name="Host",
                     payload="evil.example",
                     oracle=OracleSpec(type="header", expect="host-reflected"), marker="evil.example")
    calls = []
    results = ex.run([sc], send_fn=_fake_send(calls), in_scope=["good.example"], max_scenarios=10)
    assert calls == []  # out-of-scope destination dropped pre-send
    assert results[0]["refused"] == "out-of-scope"


# ---- write-safety gate (Task 5) ----
class _FakeElog:
    def __init__(self):
        self.events = []

    def emit(self, kind, **kw):
        self.events.append((kind, kw))

    def has(self, kind):
        return any(k == kind for k, _ in self.events)


def _wscenario(method="POST", safety="minimal-write", url="http://h/api/Feedbacks", tid="iiv-t"):
    return ex.Scenario(template_id=tid, vuln_class="improper-input-validation", tier="weak",
                       method=method, url=url, inject_at="body", param=None, payload="{}",
                       content_type="application/json",
                       oracle=OracleSpec(type="diff"), safety=safety)


def test_read_only_template_may_not_use_a_write_method():
    calls = []
    results = ex.run([_wscenario(safety="read-only")], send_fn=_fake_send(calls), in_scope=["h"])
    assert calls == []
    assert results[0]["refused"]


def test_delete_denied_even_when_minimal_write():
    calls = []
    results = ex.run([_wscenario(method="DELETE")], send_fn=_fake_send(calls), in_scope=["h"])
    assert calls == []
    assert results[0]["refused"] == "method-denied"


def test_minimal_write_post_allowed_bounded_and_audited():
    calls = []
    elog = _FakeElog()
    results = ex.run([_wscenario() for _ in range(3)], send_fn=_fake_send(calls),
                     in_scope=["h"], elog=elog)
    # 1 per (canonical-endpoint, template) -- a non-invalid-accepted write
    # (oracle type "diff" here) sends the primary ONLY; the generic baseline
    # path is unconditionally suppressed for any write (`and not is_write` in
    # `run()`), so there is no baseline call to include.
    assert len(calls) == 1
    assert elog.has("battery_minimal_write")
    assert sum(1 for r in results if r["refused"] == "minimal-write-bound") == 2


def test_unknown_method_or_missing_safety_is_denied():
    calls = []
    r1 = ex.run([_wscenario(safety=None)], send_fn=_fake_send(calls), in_scope=["h"])
    r2 = ex.run([_wscenario(method="TRACE")], send_fn=_fake_send(calls), in_scope=["h"])
    r3 = ex.run([_wscenario(method="")], send_fn=_fake_send(calls), in_scope=["h"])
    assert calls == []
    assert all(r[0]["refused"] for r in (r1, r2, r3))


def test_non_string_method_is_denied_not_raised():
    # Wave-1 review finding 5: a non-string `method` (a list here) must
    # never crash the phase -- it stringifies to something that fails every
    # known-method check and is denied, fail-closed.
    calls = []
    sc = ex.Scenario(template_id="t", vuln_class="generic", tier="weak", method=["POST"],
                     url="http://h/api/x", inject_at="body", payload="{}",
                     content_type="application/json",
                     oracle=OracleSpec(type="diff"), safety="minimal-write")
    results = ex.run([sc], send_fn=_fake_send(calls), in_scope=["h"])  # must not raise
    assert calls == []
    assert results[0]["refused"]


def test_method_override_header_on_get_is_caught_not_sent():
    # Wave-1 review finding 4: a GET carrying X-HTTP-Method-Override: DELETE
    # is a server-side write the verb-only gate must not miss -- it is
    # judged as the overridden verb (DELETE here) and denied, never sent.
    calls = []
    sc = ex.Scenario(template_id="t", vuln_class="generic", tier="weak", method="GET",
                     url="http://h/api/Users/1", inject_at="header",
                     header_name="X-HTTP-Method-Override", payload="DELETE",
                     oracle=OracleSpec(type="diff", expect="x"), marker=None,
                     safety="read-only")
    results = ex.run([sc], send_fn=_fake_send(calls), in_scope=["h"])
    assert calls == []  # never sent as a silent write
    assert results[0]["refused"] == "method-denied"


def test_write_cap_refuses_past_max_writes_per_run():
    # Wave-1 review finding 2: max_scenarios counts ALL sends (reads
    # included), never writes specifically -- the per-run write cap is an
    # INDEPENDENT ledger.
    calls = []
    scs = [_wscenario(url=f"http://h/api/Feedbacks/{i}", tid=f"t{i}") for i in range(5)]
    results = ex.run(scs, send_fn=_fake_send(calls), in_scope=["h"], max_writes=3)
    assert len(calls) == 3
    assert sum(1 for r in results if r["refused"] == "minimal-write-run-cap") == 2


def test_url_variants_of_one_endpoint_share_one_write_slot():
    # Wave-1 review finding 3: `/x`, `/x/`, `/x?q=1` must earn ONE write
    # slot, not one each -- the bound key is the canonical endpoint.
    calls = []
    scs = [
        _wscenario(url="http://h/api/Feedbacks"),
        _wscenario(url="http://h/api/Feedbacks/"),
        _wscenario(url="http://h/api/Feedbacks?x=1"),
    ]
    results = ex.run(scs, send_fn=_fake_send(calls), in_scope=["h"])
    assert len(calls) == 1
    assert sum(1 for r in results if r["refused"] == "minimal-write-bound") == 2


# ---- invalid-accepted write-PAIR mechanism (Wave-1 review resolution, option b) ----

def _iiv_scenario(*, marker="iiv-mark", url="http://h/api/Items/1", tid="iiv-t"):
    return ex.Scenario(
        template_id=tid, vuln_class="improper-input-validation", tier="weak",
        method="POST", url=url, inject_at="body",
        payload=f'{{"price": -1, "note": "{marker}"}}',
        base_body='{"price": 10, "note": "ok"}',
        content_type="application/json",
        oracle=OracleSpec(type="invalid-accepted"),
        safety="minimal-write", marker=marker,
    )


def test_invalid_accepted_end_to_end_one_write_pair_no_confirm_weak_only():
    calls = []

    def send_fn(method, url, headers, body):
        calls.append((method, url, headers, body))
        if method == "POST" and body == '{"price": 10, "note": "ok"}':
            return {"status": 201, "headers": {}, "body": "created"}
        if method == "POST":
            return {"status": 200, "headers": {}, "body": "accepted iiv-mark"}
        if method == "GET":
            return {"status": 200, "headers": {}, "body": "price is now iiv-mark on record"}
        return {"status": 404, "headers": {}, "body": ""}

    elog = _FakeElog()
    sc = _iiv_scenario()
    results = ex.run([sc], send_fn=send_fn, in_scope=["h"], elog=elog)

    assert len(results) == 1
    assert results[0]["tier"] == "weak"   # Wave-1: never strong, even with the marker echoed

    writes = [c for c in calls if c[0] == "POST"]
    reads = [c for c in calls if c[0] == "GET"]
    assert len(writes) == 2   # exactly: the sanctioned baseline write + the invalid-primary write
    assert len(reads) == 0    # no confirm-GET: the weak-only oracle would ignore it
    assert sum(1 for k, _ in elog.events if k == "battery_minimal_write") == 2


def test_invalid_accepted_catch_all_200_without_persistence_is_not_strong():
    # Wave-1 review finding 8: a 2xx primary with NO persistence/echo
    # evidence (the GraphQL/always-200 shape) must score <= weak, never
    # strong, even though both baseline and primary report 2xx.
    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": '{"success": false}'}

    sc = _iiv_scenario(marker="never-echoed-marker")
    results = ex.run([sc], send_fn=send_fn, in_scope=["h"])
    assert results[0]["tier"] != "strong"
    assert results[0]["tier"] in ("weak", "none")


# ---- Wave-1 adjudication A: write-gate hardening ----

def test_base_body_method_override_refused_nothing_sent():
    # A.1 (CRITICAL): a `_method:DELETE` smuggled in base_body reached the
    # wire because only the primary payload was scanned. The baseline leg
    # must be gated on ITS OWN effective body -> refused, NOTHING sent (not
    # even the otherwise-clean invalid primary).
    calls = []
    elog = _FakeElog()
    sc = _iiv_scenario()
    sc.base_body = '{"x":1,"_method":"DELETE"}'
    results = ex.run([sc], send_fn=_fake_send(calls), in_scope=["h"], elog=elog)
    assert calls == []
    assert results[0]["refused"] == "method-denied"
    assert not elog.has("battery_minimal_write")


def test_base_body_write_override_allowed_but_unparseable_override_refused():
    calls = []
    sc = _iiv_scenario()
    sc.base_headers = {}
    sc.base_body = '{"_method": "PATCH"}'   # a different WRITE verb is still minimal-write-allowed
    sc.safety = "minimal-write"
    ok = ex.run([sc], send_fn=_fake_send(calls), in_scope=["h"])
    assert ok[0]["refused"] is None
    calls2 = []
    sc2 = _iiv_scenario(tid="iiv-t2")
    sc2.base_body = '{"_method": "TRACE-ME"}'   # unparseable override -> fail-closed
    r2 = ex.run([sc2], send_fn=_fake_send(calls2), in_scope=["h"])
    assert calls2 == [] and r2[0]["refused"] == "method-override-denied"


def test_primary_leg_override_in_payload_refused_before_any_send():
    # The primary leg stays independently gated: a DELETE override in the
    # invalid payload refuses the whole pair before the baseline fires.
    calls = []
    sc = _iiv_scenario()
    sc.payload = '{"price": -1, "_method": "DELETE"}'
    results = ex.run([sc], send_fn=_fake_send(calls), in_scope=["h"])
    assert calls == []
    assert results[0]["refused"] == "method-denied"


def test_baseline_refused_does_not_fire_primary_or_audit():
    # A.4 + A.5: baseline write refused (egress/pacer) -> refused result, the
    # invalid primary is NOT sent, no phantom audit event, ledger untouched.
    calls = []
    elog = _FakeElog()
    ledger = ex.WriteLedger()
    results = ex.run([_iiv_scenario()], send_fn=_fake_send(calls, refused="egress-blocked"),
                     in_scope=["h"], elog=elog, write_ledger=ledger)
    assert len(calls) == 1                      # only the (refused) baseline attempt
    assert results[0]["refused"] == "egress-blocked"
    assert not elog.has("battery_minimal_write")
    assert ledger.used == 0


def test_refused_primary_write_logs_no_phantom_audit_and_no_ledger_use():
    # A.5 on the plain single-write path.
    calls = []
    elog = _FakeElog()
    ledger = ex.WriteLedger()
    results = ex.run([_wscenario()], send_fn=_fake_send(calls, refused="egress-blocked"),
                     in_scope=["h"], elog=elog, write_ledger=ledger)
    assert results[0]["refused"] == "egress-blocked"
    assert not elog.has("battery_minimal_write")
    assert ledger.used == 0


def test_pair_audit_and_ledger_count_only_sent_legs():
    # A.5: primary refused AFTER a successful baseline -> exactly one audited
    # write (the baseline) and ledger.used == 1.
    calls = []
    elog = _FakeElog()
    ledger = ex.WriteLedger()

    def send_fn(method, url, headers, body):
        calls.append(body)
        if len(calls) == 1:
            return {"status": 201, "headers": {}, "body": "created"}
        return {"status": 0, "headers": {}, "body": "", "refused": "egress-blocked"}

    results = ex.run([_iiv_scenario()], send_fn=send_fn, in_scope=["h"], elog=elog,
                     write_ledger=ledger)
    assert results[0]["refused"] == "egress-blocked"
    assert [r for k, kw in elog.events if k == "battery_minimal_write" for r in [kw["role"]]] == ["baseline"]
    assert ledger.used == 1


def test_shared_write_ledger_caps_across_run_calls():
    # A.2: two run() calls (== two hosts) sharing ONE ledger must not exceed
    # max_writes in total. Without sharing each call would get its own 3.
    ledger = ex.WriteLedger()
    calls = []
    a = [_wscenario(url=f"http://h/api/A/{i}", tid=f"a{i}") for i in range(3)]
    b = [_wscenario(url=f"http://h2/api/B/{i}", tid=f"b{i}") for i in range(3)]
    ra = ex.run(a, send_fn=_fake_send(calls), in_scope=["h", "h2"], max_writes=4, write_ledger=ledger)
    rb = ex.run(b, send_fn=_fake_send(calls), in_scope=["h", "h2"], max_writes=4, write_ledger=ledger)
    assert len(calls) == 4 and ledger.used == 4
    assert sum(1 for r in ra + rb if r["refused"] == "minimal-write-run-cap") == 2


def test_canonical_key_lowercases_host_drops_default_port_and_userinfo():
    k = ex._canonical_endpoint_key
    base = k("http://h/api/x")
    assert k("http://H/api/x") == base
    assert k("http://h:80/api/x") == base
    assert k("http://u:p@h/api/x") == base
    assert k("http://h/api/x/?q=1") == base
    assert k("HTTPS://Ex.COM:443/a") == k("https://ex.com/a")
    assert k("https://ex.com:8443/a") != k("https://ex.com/a")   # non-default port stays distinct


def test_userinfo_and_port_variants_share_one_write_slot():
    calls = []
    scs = [_wscenario(url="http://h/api/F"), _wscenario(url="http://H:80/api/F"),
           _wscenario(url="http://bob@h/api/F")]
    results = ex.run(scs, send_fn=_fake_send(calls), in_scope=["h"])
    assert len(calls) == 1
    assert sum(1 for r in results if r["refused"] == "minimal-write-bound") == 2
