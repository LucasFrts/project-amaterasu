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
    assert len(reads) == 0    # no id/Location in the primary response -> confirm-GET skipped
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


# ---- invalid-accepted structural strong-path (merged Task 3, spec "## Adjudication" C) ----


def _iiv_scenario_field(*, field="rating", value=-1, url="http://h/api/Items",
                        tid="iiv-t", base_body='{"rating": 1}',
                        payload='{"rating": -1}'):
    return ex.Scenario(
        template_id=tid, vuln_class="improper-input-validation", tier="weak",
        method="POST", url=url, inject_at="body",
        payload=payload, base_body=base_body,
        content_type="application/json",
        oracle=OracleSpec(type="invalid-accepted", iv_field=field, iv_value=value),
        safety="minimal-write", marker=str(value),
    )


def test_invalid_accepted_end_to_end_strong_via_record_targeting_confirm_get():
    # The full write-PAIR + record-confirm mechanism: baseline write (201,
    # echoes the valid value), invalid-primary write (201, returns an
    # `id`), confirm-GET of /api/Items/<id> shows the injected value
    # genuinely persisted -> strong. Security F1: the executor now reads
    # BOTH records back -- the baseline's own confirm-GET (/api/Items/1)
    # must fire too, symmetric with the primary's (/api/Items/2).
    calls = []

    def send_fn(method, url, headers, body):
        calls.append((method, url, headers, body))
        if method == "POST" and body == '{"rating": 1}':
            return {"status": 201, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        if method == "POST":
            return {"status": 201, "headers": {}, "body": '{"id": 2, "rating": -1}'}
        if method == "GET" and url == "http://h/api/Items/1":
            return {"status": 200, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        if method == "GET" and url == "http://h/api/Items/2":
            return {"status": 200, "headers": {}, "body": '{"id": 2, "rating": -1}'}
        raise AssertionError(f"unexpected send {method} {url}")

    sc = _iiv_scenario_field()
    results = ex.run([sc], send_fn=send_fn, in_scope=["h"])

    assert results[0]["tier"] == "strong"
    assert results[0]["oracle"].evidence["confirmed_value"] == -1
    assert results[0]["oracle"].evidence["baseline_value"] == 1
    reads = [c for c in calls if c[0] == "GET"]
    writes = [c for c in calls if c[0] == "POST"]
    assert len(writes) == 2          # the sanctioned write-pair
    assert len(reads) == 2           # BOTH confirm-GETs -- reads, never writes
    assert {r[1] for r in reads} == {"http://h/api/Items/1", "http://h/api/Items/2"}


def test_invalid_accepted_confirm_get_is_a_read_not_counted_against_write_budget():
    # The confirm-GET must never spend the write-cap: with max_writes=2 (the
    # exact size of one write-pair), the pair AND BOTH its confirm-GETs all
    # still go out for a single IIV scenario.
    def send_fn(method, url, headers, body):
        if method == "POST" and body == '{"rating": 1}':
            return {"status": 201, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        if method == "POST":
            return {"status": 201, "headers": {}, "body": '{"id": 7, "rating": -1}'}
        if url == "http://h/api/Items/1":
            return {"status": 200, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        return {"status": 200, "headers": {}, "body": '{"id": 7, "rating": -1}'}

    ledger = ex.WriteLedger()
    results = ex.run([_iiv_scenario_field()], send_fn=send_fn, in_scope=["h"],
                     max_writes=2, write_ledger=ledger)
    assert results[0]["tier"] == "strong"
    assert ledger.used == 2   # exactly the write-pair; neither confirm-GET cost anything


def test_invalid_accepted_weak_end_to_end_when_server_clamps_the_value():
    # Accepted (2xx) but the confirm record shows the ORIGINAL value, not
    # the injected one -- the server silently clamped/ignored it. Must
    # never be strong.
    def send_fn(method, url, headers, body):
        if method == "POST" and body == '{"rating": 1}':
            return {"status": 201, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        if method == "POST":
            return {"status": 201, "headers": {}, "body": '{"id": 2, "rating": 0}'}
        return {"status": 200, "headers": {}, "body": '{"id": 2, "rating": 0}'}  # clamped to 0

    results = ex.run([_iiv_scenario_field()], send_fn=send_fn, in_scope=["h"])
    assert results[0]["tier"] == "weak"
    assert results[0]["oracle"].evidence["why"] == "accepted-not-structurally-confirmed"


def test_invalid_accepted_weak_end_to_end_when_no_id_recoverable_confirm_skipped():
    # The invalid-primary response carries neither an id/`_id` key nor a
    # Location header -- the executor must skip ITS confirm-GET entirely
    # (never a collection-GET fallback) and the oracle caps at weak. The
    # baseline's OWN confirm-GET still fires (its write response DOES carry
    # a recoverable id) -- only the primary leg's is skipped here.
    calls = []

    def send_fn(method, url, headers, body):
        calls.append((method, url))
        if method == "POST" and body == '{"rating": 1}':
            return {"status": 201, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        if method == "POST":
            return {"status": 201, "headers": {}, "body": '{"rating": -1}'}  # no id at all
        if method == "GET" and url == "http://h/api/Items/1":
            return {"status": 200, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        raise AssertionError(f"unexpected send {method} {url}")

    results = ex.run([_iiv_scenario_field()], send_fn=send_fn, in_scope=["h"])
    assert results[0]["tier"] == "weak"
    assert results[0]["oracle"].evidence["why"] == "accepted-no-confirm-record"
    gets = [c for c in calls if c[0] == "GET"]
    assert gets == [("GET", "http://h/api/Items/1")]  # only the baseline's own confirm-GET


def test_invalid_accepted_weak_end_to_end_mass_assignment_ignored_field():
    # Admin Registration shape: the server accepts (2xx) and returns an id,
    # but the confirm record simply never carries the privileged key at
    # all -- never strong.
    def send_fn(method, url, headers, body):
        if method == "POST" and body == '{"email": "x"}':
            return {"status": 201, "headers": {}, "body": '{"id": 1, "email": "x"}'}
        if method == "POST":
            return {"status": 201, "headers": {}, "body": '{"id": 2, "email": "x"}'}
        return {"status": 200, "headers": {}, "body": '{"id": 2, "email": "x"}'}  # no isAdmin key

    sc = _iiv_scenario_field(field="isAdmin", value=True,
                             base_body='{"email": "x"}', payload='{"email": "x", "isAdmin": true}')
    results = ex.run([sc], send_fn=send_fn, in_scope=["h"])
    assert results[0]["tier"] == "weak"
    assert results[0]["oracle"].evidence["why"] == "accepted-not-structurally-confirmed"


def test_invalid_accepted_weak_end_to_end_on_2xx_validation_rejection_echo():
    # A 2xx response that is actually a rejection dressed up as success,
    # echoing the invalid value IN THE PRIMARY BODY -- the oracle must
    # never treat that as the confirm record. The real confirm-GET shows
    # the baseline's unchanged record.
    def send_fn(method, url, headers, body):
        if method == "POST" and body == '{"username": "x"}':
            return {"status": 201, "headers": {}, "body": '{"id": 1, "username": "x"}'}
        if method == "POST":
            # 2xx, but this IS the rejection -- it echoes the empty value
            # and also hands back an id for the record-targeting GET.
            return {"status": 200, "headers": {}, "body": '{"id": 1, "success": false, "username": ""}'}
        return {"status": 200, "headers": {}, "body": '{"id": 1, "username": "x"}'}  # unchanged record

    sc = _iiv_scenario_field(field="username", value="",
                             base_body='{"username": "x"}', payload='{"username": ""}')
    results = ex.run([sc], send_fn=send_fn, in_scope=["h"])
    assert results[0]["tier"] == "weak"
    assert results[0]["oracle"].evidence["why"] == "accepted-not-structurally-confirmed"


def test_invalid_accepted_confirm_get_url_built_from_location_header():
    # `Location` header is preferred over a body id when both are present.
    calls = []

    def send_fn(method, url, headers, body):
        calls.append((method, url))
        if method == "POST" and body == '{"rating": 1}':
            return {"status": 201, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        if method == "POST":
            return {"status": 201, "headers": {"Location": "/api/Items/9"}, "body": ""}
        if method == "GET" and url == "http://h/api/Items/1":
            return {"status": 200, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        if method == "GET" and url == "http://h/api/Items/9":
            return {"status": 200, "headers": {}, "body": '{"id": 9, "rating": -1}'}
        raise AssertionError(f"unexpected send {method} {url}")

    results = ex.run([_iiv_scenario_field()], send_fn=send_fn, in_scope=["h"])
    assert results[0]["tier"] == "strong"
    assert ("GET", "http://h/api/Items/9") in calls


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


# ---- security F1 follow-ups: Juice-Shop-realistic envelope + scope gate ----


def test_confirm_get_scope_filtered_even_for_non_library_source():
    # Security minor: pf.scope_filter on a confirm-GET must run
    # UNCONDITIONALLY, not gated to `sc.source == "library"` -- a
    # non-library-sourced write-PAIR scenario (which skips the primary
    # send's own library-only payload/scope gate) must still have BOTH its
    # confirm-GETs scope-checked, or a stale/out-of-scope collection URL
    # leaks a real outbound GET nobody ever audited.
    sc = ex.Scenario(
        template_id="t", vuln_class="improper-input-validation", tier="weak",
        method="POST", url="http://evil.example/api/Items", inject_at="body",
        payload='{"rating": -1}', base_body='{"rating": 1}',
        content_type="application/json",
        oracle=OracleSpec(type="invalid-accepted", iv_field="rating", iv_value=-1),
        safety="minimal-write", marker="-1", source="forge",
    )
    calls = []

    def send_fn(method, url, headers, body):
        calls.append((method, url))
        if method == "GET":
            raise AssertionError(f"confirm-GET must never reach send_fn out of scope: {url}")
        if body == '{"rating": 1}':
            return {"status": 201, "headers": {}, "body": '{"id": 1, "rating": 1}'}
        return {"status": 201, "headers": {}, "body": '{"id": 2, "rating": -1}'}

    ex.run([sc], send_fn=send_fn, in_scope=["good.example"])
    assert all(c[0] != "GET" for c in calls)


def test_invalid_accepted_strong_with_juiceshop_style_data_envelope():
    # bug-hunter F1: Juice Shop (finale REST) wraps EVERY record --
    # `{"status": "success", "data": {...}}` on both the write response
    # and a GET. A flat body_shape test fixture is exactly the trap that
    # made this feature silently never fire on a real Juice-Shop-shaped
    # app; the executor/oracle pipeline must unwrap it end to end.
    def send_fn(method, url, headers, body):
        if method == "POST" and body == '{"rating": 1}':
            return {"status": 200, "headers": {},
                    "body": '{"status":"success","data":{"id": 1, "rating": 1}}'}
        if method == "POST":
            return {"status": 200, "headers": {},
                    "body": '{"status":"success","data":{"id": 2, "rating": -1}}'}
        if url == "http://h/api/Items/1":
            return {"status": 200, "headers": {},
                    "body": '{"status":"success","data":{"id": 1, "rating": 1}}'}
        return {"status": 200, "headers": {},
                "body": '{"status":"success","data":{"id": 2, "rating": -1}}'}

    results = ex.run([_iiv_scenario_field()], send_fn=send_fn, in_scope=["h"])
    assert results[0]["tier"] == "strong"
    assert results[0]["oracle"].evidence["confirmed_value"] == -1
    assert results[0]["oracle"].evidence["baseline_value"] == 1


# ---- bug-hunter F2: identity-field fillers must not collide on a real ----
# ---- unique key across the baseline and invalid-primary writes        ----


def test_build_valid_body_nonces_identity_fields_so_two_calls_never_collide():
    from amaterasu.agent.battery import iv_mutate
    shape = {"email": "str", "rating": "int"}
    a = iv_mutate.build_valid_body(shape)
    b = iv_mutate.build_valid_body(shape)
    assert a["email"] != b["email"]           # two independent calls -> two emails
    assert a["email"].count("@") == 1 and a["email"].endswith("@example.com")
    assert a["rating"] == b["rating"] == 1    # non-identity field stays stable/non-degenerate


def test_invalid_accepted_end_to_end_no_unique_email_collision():
    # bug-hunter F2 mutation-proof: a real app rejects a duplicate email on
    # the SECOND create with a 409 (or similar), which previously made the
    # invalid-primary write fail with `primary-rejected` even though the
    # oracle's actual target field (`rating`) was never the problem -- a
    # static "x" filler on `email` made the baseline and primary writes
    # collide on that unique column. Format-aware, per-call nonce fillers
    # (bug-hunter F2/F7) must make both creates succeed.
    seen_emails = []

    def send_fn(method, url, headers, body):
        import json as _json
        b = _json.loads(body)
        if b["email"] in seen_emails:
            return {"status": 409, "headers": {}, "body": '{"error": "email taken"}'}
        seen_emails.append(b["email"])
        rid = len(seen_emails)
        return {"status": 201, "headers": {}, "body": _json.dumps({"id": rid, **b})}

    def get_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "{}"}

    body_shape = {"email": "str", "rating": "int"}
    from amaterasu.agent.battery import iv_mutate
    mut = iv_mutate.apply(mutation="negative-zero", body_shape=body_shape,
                          target_field_names=["rating"], target_field_types=["int", "float"])
    assert mut is not None

    def combined_send(method, url, headers, body):
        if method == "GET":
            return get_fn(method, url, headers, body)
        return send_fn(method, url, headers, body)

    import json as _json
    sc = ex.Scenario(
        template_id="iiv-negative-zero", vuln_class="improper-input-validation", tier="weak",
        method="POST", url="http://h/api/Users", inject_at="body",
        payload=_json.dumps(mut.invalid_body), base_body=_json.dumps(mut.valid_body),
        content_type="application/json",
        oracle=OracleSpec(type="invalid-accepted", iv_field=mut.field, iv_value=mut.value),
        safety="minimal-write", marker=str(mut.value),
    )
    results = ex.run([sc], send_fn=combined_send, in_scope=["h"])
    assert results[0]["refused"] is None
    assert results[0]["oracle"].evidence["baseline_status"] == 201
    assert results[0]["oracle"].evidence["primary_status"] == 201   # no 409 collision


# ---- bug-hunter F3/F4: to_scenarios must emit the grounded variants -------


def test_to_scenarios_emits_both_negative_and_zero_variants():
    t = Template(
        id="iiv-negative-zero", vuln_class="improper-input-validation",
        match=Match(tech_sig=["*"], class_profile=["improper-input-validation"]),
        send=Send(method="POST", inject_at="body", content_type="application/json",
                 mutation="negative-zero", mutation_field_names=["rating"],
                 mutation_field_types=["int", "float"]),
        oracle=OracleSpec(type="invalid-accepted"),
        tier="weak", safety="minimal-write",
    )
    ep = {"method": "POST", "path": "/api/Items", "url": "http://h/api/Items",
         "params": [], "body_shape": {"rating": "int"}}
    scenarios = ex.to_scenarios([(t, ep)], base_url="http://h")
    values = sorted(sc.oracle.iv_value for sc in scenarios)
    assert values == [-1, 0]
    assert len({sc.template_id for sc in scenarios}) == 2   # independently write-budgeted


def test_to_scenarios_emits_all_grounded_privileged_field_variants():
    t = Template(
        id="iiv-privileged-field", vuln_class="improper-input-validation",
        match=Match(tech_sig=["*"], class_profile=["improper-input-validation"]),
        send=Send(method="POST", inject_at="body", content_type="application/json",
                 mutation="privileged-field",
                 mutation_extra_fields=[
                     {"name": "role", "value": "admin"},
                     {"name": "isAdmin", "value": True},
                     {"name": "admin", "value": True},
                 ]),
        oracle=OracleSpec(type="invalid-accepted"),
        tier="weak", safety="minimal-write",
    )
    ep = {"method": "POST", "path": "/api/Users", "url": "http://h/api/Users",
         "params": [], "body_shape": {"email": "str"}}
    scenarios = ex.to_scenarios([(t, ep)], base_url="http://h")
    fields = sorted(sc.oracle.iv_field for sc in scenarios)
    assert fields == ["admin", "isAdmin", "role"]
    assert len({sc.template_id for sc in scenarios}) == 3   # independently write-budgeted


def test_to_scenarios_privileged_field_single_variant_back_compat():
    # The singular `mutation_extra_field` key (pre-existing templates) must
    # still produce exactly one scenario.
    t = Template(
        id="iiv-privileged-field-old", vuln_class="improper-input-validation",
        match=Match(tech_sig=["*"], class_profile=["improper-input-validation"]),
        send=Send(method="POST", inject_at="body", content_type="application/json",
                 mutation="privileged-field",
                 mutation_extra_field={"name": "isAdmin", "value": True}),
        oracle=OracleSpec(type="invalid-accepted"),
        tier="weak", safety="minimal-write",
    )
    ep = {"method": "POST", "path": "/api/Users", "url": "http://h/api/Users",
         "params": [], "body_shape": {"email": "str"}}
    scenarios = ex.to_scenarios([(t, ep)], base_url="http://h")
    assert len(scenarios) == 1
    assert scenarios[0].oracle.iv_field == "isAdmin"
    assert scenarios[0].template_id.startswith("iiv-privileged-field-old")


# --- account-enumeration paired-send branch (READ-ONLY, GET only) ----------

def _ae_scenario(valid="victim@h.com", url="http://h/check-email"):
    return ex.Scenario(template_id="acct-enum", vuln_class="account-enumeration",
                       tier="weak", method="GET", url=url, inject_at="param",
                       param="email", oracle=OracleSpec(type="account-enum"),
                       valid_identifier=valid, source="library")


def _ae_send(calls, *, distinguishable=True):
    def send_fn(method, url, headers, body):
        calls.append((method, url, headers, body))
        invalid = "nonexistent-" in url
        if distinguishable and invalid:
            return {"status": 404, "headers": {}, "body": "no such account"}
        return {"status": 200, "headers": {}, "body": "account exists, reset sent"}
    return send_fn


def test_account_enum_strong_on_repeatable_status_diff():
    calls = []
    results = ex.run([_ae_scenario()], send_fn=_ae_send(calls),
                     in_scope=["h"], max_scenarios=50)
    assert len(results) == 1
    assert results[0]["oracle"].tier == "strong"
    # 2 rounds x (valid+invalid) = 4 GETs, all READ (never a write verb)
    assert len(calls) == 4
    assert all(c[0] == "GET" for c in calls)


def test_account_enum_no_identifier_refused_no_sends():
    calls = []
    results = ex.run([_ae_scenario(valid=None)], send_fn=_ae_send(calls),
                     in_scope=["h"], max_scenarios=50)
    assert results[0]["refused"] == "account-enum-no-identifier"
    assert calls == []


def test_account_enum_indistinguishable_not_confirmed():
    calls = []
    results = ex.run([_ae_scenario()], send_fn=_ae_send(calls, distinguishable=False),
                     in_scope=["h"], max_scenarios=50)
    assert results[0]["oracle"].tier == "none"


def test_account_enum_out_of_scope_sends_nothing():
    calls = []
    results = ex.run([_ae_scenario(url="http://evil.example/check-email")],
                     send_fn=_ae_send(calls), in_scope=["h"], max_scenarios=50)
    assert calls == []
    assert results[0]["oracle"].tier != "strong"
