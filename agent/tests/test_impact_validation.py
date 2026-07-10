from amaterasu.agent import impact_validation as iv


class _Gate:
    def allows(self, url):  # permissive scope gate for these unit tests
        return True


def _send_fn_unused(method, url, headers, body):  # must NOT be called on skip paths
    raise AssertionError("send_fn called on a skip path")


def test_is_authz_matches_family():
    assert iv._is_authz("IDOR") is True
    assert iv._is_authz("broken-access-control") is True
    assert iv._is_authz("xss") is False
    assert iv._is_authz("") is False


def test_build_instance_from_url():
    inst = iv._build_instance({"url": "https://h.t/api/acct/1", "method": "get"})
    assert inst == {"method": "GET", "url": "https://h.t/api/acct/1",
                    "headers": {}, "body": None}


def test_build_instance_falls_back_to_seed_url():
    inst = iv._build_instance({}, seed_url="https://h.t/x")
    assert inst["url"] == "https://h.t/x"


def test_build_instance_none_without_url():
    assert iv._build_instance({}, seed_url="") is None


def test_resolve_identities_positional():
    a, b = {"name": "alice"}, {"name": "bob"}
    owner, other = iv._resolve_identities({}, [a, b])
    assert owner is a and other is b


def test_resolve_identities_single_gives_none_other():
    a = {"name": "alice"}
    owner, other = iv._resolve_identities({}, [a])
    assert owner is a and other is None


def test_resolve_identities_honors_named_owner():
    a, b = {"name": "alice"}, {"name": "bob"}
    owner, other = iv._resolve_identities({"identity": "bob"}, [a, b])
    assert owner is b and other is a


def test_impact_check_none_on_non_authz():
    r = iv.impact_check({"vuln_class": "xss", "url": "https://h.t/x"},
                        theory=None, identities=[{"name": "a"}],
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


def test_impact_check_none_on_no_identities():
    r = iv.impact_check({"vuln_class": "idor", "url": "https://h.t/x"},
                        theory=None, identities=[],
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


def test_impact_check_none_on_no_url():
    r = iv.impact_check({"vuln_class": "idor"},
                        theory=None, identities=[{"name": "a"}],
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


def test_impact_check_none_on_internal_error():
    # identities not a list -> resolution raises -> fail-safe None
    r = iv.impact_check({"vuln_class": "idor", "url": "https://h.t/x"},
                        theory=None, identities=object(),
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


class _Theory:
    impact_bet = {"claim": "cross-user account read"}


def _body_send_fn(bodies):
    """bodies: dict method+url -> body string; identity chosen via a marker header.
    We key the returned body on the injected Cookie so own/cross/unauth differ."""
    calls = []

    def send(method, url, headers, body):
        calls.append((method, url, dict(headers or {})))
        cookie = (headers or {}).get("Cookie", "")
        return {"status": 200, "headers": {}, "body": bodies.get(cookie, "PUBLIC")}
    send.calls = calls
    return send


def _idty(name, cookie_val):
    return {"name": name, "cookies": {"sid": cookie_val}}


def test_run_flags_idor_when_cross_reads_owner_body():
    # owner cookie sid=own -> "SECRET"; cross cookie sid=oth -> also "SECRET" (leak)
    bodies = {"sid=own": "SECRET-OWNER-DATA", "sid=oth": "SECRET-OWNER-DATA"}
    send = _body_send_fn(bodies)
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/acct/1"},
        theory=_Theory(), identities=[_idty("alice", "own"), _idty("bob", "oth")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["top"] is not None
    assert r["top"]["vuln_class"] == "idor"
    assert r["bet_claim"] == "cross-user account read"
    assert r["identities_used"] == {"owner": "alice", "other": "bob"}


def test_run_flags_bac_when_unauth_reads_owner_body_single_identity():
    # single identity -> other None -> own vs unauth; unauth returns same body -> bac
    bodies = {"sid=own": "SECRET", "": "SECRET"}  # unauth (no cookie) leaks
    send = _body_send_fn(bodies)
    r = iv.impact_check(
        {"vuln_class": "bac", "url": "https://h.t/api/acct/1"},
        theory=None, identities=[_idty("alice", "own")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["identities_used"] == {"owner": "alice", "other": None}
    assert r["top"] is not None and r["top"]["vuln_class"] == "bac"


def test_run_empty_verdicts_when_no_leak():
    # every identity gets a distinct body -> no cross/unauth match -> [] verdicts
    bodies = {"sid=own": "OWNER", "sid=oth": "OTHER", "": "PUBLIC"}
    send = _body_send_fn(bodies)
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/acct/1"},
        theory=None, identities=[_idty("alice", "own"), _idty("bob", "oth")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["verdicts"] == []
    assert r["top"] is None


def test_run_no_destructive_traffic_on_non_idempotent():
    # POST candidate -> replay refuses own (confirm=False) -> no owner baseline
    # established -> None (pure-LLM fallback), NOT a misleading "no access" verdict.
    # send_fn must never be called (zero mutating traffic sent).
    send = _body_send_fn({})
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/acct/1", "method": "POST"},
        theory=None, identities=[_idty("alice", "own"), _idty("bob", "oth")],
        scope_gate=_Gate(), send_fn=send)
    assert r is None                    # no owner baseline -> couldn't test -> None
    assert send.calls == []             # PROOF: zero mutating traffic sent
