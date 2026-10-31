"""Tests for agent/corpus_probe.py — liveness + param-removed baseline pass
(Task 4, docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md).

Review focus #1 this task owns: an archive corpus that is mostly dead — the
liveness pass must mark dead URLs without letting them reach an oracle, and
must not spend a probe per duplicate.

Round-1 fix-review tests (findings 1-15 on this file) are grouped below the
original coverage, each named for the breakage it would catch if its fix were
reverted.
"""
from __future__ import annotations

from amaterasu.agent.corpus import RequestRecord, from_capture, from_url
from amaterasu.agent.corpus_probe import (
    _PROBE_MARKER,
    is_probe_worthy,
    probe_corpus,
)


def _recorder():
    """Fake send_fn; records every URL sent, in order (same shape as the
    replay.py/test_replay.py convention: send_fn(method, url, headers, body)
    -> {status, headers, body}). Echoes the probe marker back only when the
    marker is present in the request URL (the way a reflecting endpoint
    would), never the archived param value — the probe never sends that."""
    sent: list = []

    def send_fn(method, url, headers, body):
        sent.append(url)
        if url == "https://h/dead":
            return {"status": 404, "headers": {}, "body": "not found"}
        if url.startswith("https://h/a"):
            if _PROBE_MARKER in url:
                return {"status": 200, "headers": {}, "body": f"you asked for {_PROBE_MARKER}"}
            return {"status": 200, "headers": {}, "body": "plain page"}
        return {"status": 200, "headers": {}, "body": "ok"}
    send_fn.sent = sent
    return send_fn


class _AllowGate:
    def allows(self, url):
        return True


class _OnlyHostGate:
    def __init__(self, host):
        self._host = host

    def allows(self, url):
        from urllib.parse import urlparse
        return urlparse(url).netloc == self._host


class _SpyPacer:
    def __init__(self):
        self.acquired = 0
        self.hosts: list = []

    def acquire(self, host):
        self.acquired += 1
        self.hosts.append(host)
        return 0.0


# --- original coverage (updated for the marker-based probe value) ---------

def test_dead_url_is_marked_not_live_and_sends_no_second_probe():
    rec_404 = from_url("https://h/dead", source="gau")
    recorder = _recorder()
    rows = probe_corpus([rec_404], send_fn=recorder, scope_gate=_AllowGate())
    assert rows[0]["live"] is False
    assert recorder.sent == ["https://h/dead"]


def test_live_url_gets_a_param_removed_baseline():
    rec_with_param = from_url("https://h/a?id=1", source="gau")
    recorder = _recorder()
    rows = probe_corpus([rec_with_param], send_fn=recorder, scope_gate=_AllowGate())
    assert rows[0]["baseline_status"] is not None
    assert "id=" not in recorder.sent[-1]          # baseline drops the param


def test_param_echo_is_true_when_only_the_param_request_echoes():
    rec_with_param = from_url("https://h/a?id=1", source="gau")
    recorder = _recorder()
    rows = probe_corpus([rec_with_param], send_fn=recorder, scope_gate=_AllowGate())
    assert rows[0]["param_echo"] is True


def test_param_echo_is_false_when_the_baseline_echoes_too():
    def send_fn(method, url, headers, body):
        # error page echoes the marker whether or not the param is present -> no signal
        return {"status": 200, "headers": {}, "body": f"error: {_PROBE_MARKER} required"}

    rec_with_param = from_url("https://h/a?id=1", source="gau")
    rows = probe_corpus([rec_with_param], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["param_echo"] is False


def test_out_of_scope_record_is_refused_and_never_sent():
    rec_evil = from_url("https://evil.test/x", source="gau")
    recorder = _recorder()
    rows = probe_corpus([rec_evil], send_fn=recorder, scope_gate=_OnlyHostGate("h"))
    assert "scope" in rows[0]["refused"]
    assert recorder.sent == []


def test_duplicate_records_are_probed_once():
    rec_a = from_url("https://h/a?id=1", source="gau")
    rec_a_same_shape = from_url("https://h/a?id=999", source="katana")
    recorder = _recorder()
    rows = probe_corpus([rec_a, rec_a_same_shape], send_fn=recorder, scope_gate=_AllowGate())
    assert len(recorder.sent) <= 2                 # one probe + one baseline
    assert len(rows) == 1


def test_every_send_goes_through_the_pacer_when_one_is_given():
    rec_a = from_url("https://h/a?id=1", source="gau")
    recorder = _recorder()
    spy_pacer = _SpyPacer()
    probe_corpus([rec_a], send_fn=recorder, scope_gate=_AllowGate(), pacer=spy_pacer)
    assert spy_pacer.acquired >= 1


def test_per_host_cap_truncates_without_raising():
    recs = [from_url(f"https://h/p{i}?id={i}", source="gau") for i in range(5)]
    recorder = _recorder()
    rows = probe_corpus(recs, send_fn=recorder, scope_gate=_AllowGate(), cap=2)
    assert len(rows) == 2


def test_a_malformed_url_is_refused_without_calling_scope_gate_or_send_fn():
    rec_bad = from_url("not-a-url", source="gau")

    calls = {"scope": 0}

    class _CountingGate:
        def allows(self, url):
            calls["scope"] += 1
            return True

    recorder = _recorder()
    rows = probe_corpus([rec_bad], send_fn=recorder, scope_gate=_CountingGate())
    assert rows[0]["live"] is False
    assert rows[0]["refused"]
    assert recorder.sent == []
    assert calls["scope"] == 0


def test_is_probe_worthy_rejects_malformed_or_non_http_urls():
    assert is_probe_worthy(from_url("https://h/a", source="gau")) is True
    assert is_probe_worthy(from_url("not-a-url", source="gau")) is False


def test_a_refused_record_never_raises_and_yields_a_row():
    rec_evil = from_url("https://evil.test/x", source="gau")
    rows = probe_corpus([rec_evil], send_fn=_recorder(), scope_gate=_OnlyHostGate("h"))
    assert len(rows) == 1
    assert rows[0]["record"] is rec_evil


# --- Finding 1 / 14: no-query record must not get a byte-identical second GET ---

def test_no_query_record_sends_exactly_one_request_and_no_baseline():
    rec_bare = from_url("https://h/static/app.js", source="gau")
    recorder = _recorder()
    rows = probe_corpus([rec_bare], send_fn=recorder, scope_gate=_AllowGate())
    assert recorder.sent == ["https://h/static/app.js"]
    assert rows[0]["live"] is True
    assert rows[0]["baseline_status"] is None
    assert rows[0]["param_echo"] is False


def test_json_body_record_with_no_query_sends_exactly_one_request():
    rec_body = from_capture(
        {"method": "POST", "url": "https://h/api", "headers": {"Content-Type": "application/json"},
         "body": '{"amount": 1}'},
        source="replay",
    )
    recorder = _recorder()
    probe_corpus([rec_body], send_fn=recorder, scope_gate=_AllowGate())
    assert recorder.sent == ["https://h/api"]


# --- Finding 2: an injected seam that raises must not lose earlier rows ---

def test_scope_gate_raising_still_yields_a_row_per_record():
    recs = [from_url("https://h/a?id=1", source="gau"), from_url("https://h/b?id=2", source="gau")]

    class _RaisingGate:
        def allows(self, url):
            if url.endswith("/a"):
                raise ValueError("boom")
            return True

    rows = probe_corpus(recs, send_fn=_recorder(), scope_gate=_RaisingGate())
    assert len(rows) == 2
    assert any(r["refused"] for r in rows)


def test_pacer_raising_still_yields_a_row_per_record():
    recs = [from_url("https://h/a?id=1", source="gau")]

    class _RaisingPacer:
        def acquire(self, host):
            raise RuntimeError("pacer exploded")

    rows = probe_corpus(recs, send_fn=_recorder(), scope_gate=_AllowGate(), pacer=_RaisingPacer())
    assert len(rows) == 1
    assert rows[0]["refused"]


def test_send_fn_raising_still_yields_a_row_per_record_before_and_after():
    good_before = from_url("https://h/ok1?id=1", source="gau")
    good_after = from_url("https://h/ok2?id=2", source="gau")

    def raising_send_fn(method, url, headers, body):
        raise ConnectionError("refused")

    rows = probe_corpus([good_before, good_after], send_fn=raising_send_fn, scope_gate=_AllowGate())
    assert len(rows) == 2
    assert all(r["live"] is False for r in rows)


# --- Finding 3 / 9: 403-WAF / 429 / 5xx / non-int status must not be "live" ---

def test_waf_block_body_is_not_live_even_on_a_403():
    def send_fn(method, url, headers, body):
        return {"status": 403, "headers": {}, "body": "Request blocked by Cloudflare"}

    rec = from_url("https://h/x?id=1", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is False
    assert rows[0]["refused"] == "waf-block"


def test_plain_app_403_without_waf_signature_stays_live():
    def send_fn(method, url, headers, body):
        return {"status": 403, "headers": {}, "body": "Forbidden: insufficient role"}

    rec = from_url("https://h/x?id=1", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is True


# --- R4(a): is_waf_block_response must be status-gated. CONFIRMED worst
# defect in the branch (precision audit P1). A live 200 page carrying a
# Cloudflare Insights beacon or a /cdn-cgi/ script URL -- i.e. most pages of
# most Cloudflare-fronted targets -- was marked refused="waf-block" and
# deleted from the corpus, on the most common target shape.

def test_a_200_carrying_a_waf_signature_stays_live_not_waf_block():
    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {},
                "body": "<html><script src='/cdn-cgi/scripts/rocket-loader.min.js'>"
                        "cloudflare</script>real app content here</html>"}

    rec = from_url("https://h/x?id=1", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is True
    assert rows[0]["refused"] != "waf-block"


def test_a_406_carrying_a_waf_signature_is_still_refused():
    def send_fn(method, url, headers, body):
        return {"status": 406, "headers": {}, "body": "Request blocked by Akamai"}

    rec = from_url("https://h/x?id=1", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is False
    assert rows[0]["refused"] == "waf-block"


# --- R4(b): 400/429/5xx become "inconclusive", never flatly "dead" ---------

def test_400_is_re_probed_with_the_records_own_unmutated_values():
    """A typed param (?id=) rejecting the alnum marker with 400 must not be
    discarded outright -- the module re-probes once with the record's own
    (already-redaction-filtered) real query value before declaring
    anything. Here the real value succeeds -> the record ends up live."""
    calls = []

    def send_fn(method, url, headers, body):
        calls.append(url)
        if _PROBE_MARKER in url:
            return {"status": 400, "headers": {}, "body": "bad request"}
        return {"status": 200, "headers": {}, "body": "ok, real id accepted"}

    rec = from_url("https://h/x?id=42", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    # marker probe (400) + unmutated retry (200, now live) + baseline (the
    # record has query params, so a live result still gets its baseline leg).
    assert len(calls) == 3, calls
    assert rows[0]["live"] is True
    assert rows[0]["verdict"] == "live"


def test_400_that_stays_400_on_retry_is_inconclusive_not_dead():
    def send_fn(method, url, headers, body):
        return {"status": 400, "headers": {}, "body": "always bad"}

    rec = from_url("https://h/x?id=42", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is False
    assert rows[0]["verdict"] == "inconclusive"


def test_429_backs_off_through_the_pacer_and_re_probes_once():
    from amaterasu.agent.pacer import Pacer

    calls = []

    def send_fn(method, url, headers, body):
        calls.append(url)
        return {"status": 429, "headers": {}, "body": "rate limited"}

    waits = []
    pacer = Pacer(per_host_rps=1000, per_apex_rps=1000,
                  sleep_fn=lambda s: waits.append(s))
    rec = from_url("https://h/x?id=1", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate(), pacer=pacer)
    assert len(calls) == 2, "429 must trigger exactly one re-probe"
    assert rows[0]["live"] is False
    assert rows[0]["verdict"] == "inconclusive"


def test_5xx_keeps_the_record_with_a_type_confusion_marker():
    calls = []

    def send_fn(method, url, headers, body):
        calls.append(url)
        return {"status": 500, "headers": {}, "body": "SQL syntax error near..."}

    rec = from_url("https://h/x?id=1", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert len(calls) == 1, "5xx gets no retry"
    assert rows[0]["live"] is False
    assert rows[0]["verdict"] == "inconclusive"
    assert rows[0]["type_confusion"] is True


def test_429_and_5xx_do_not_spend_a_baseline_request():
    cases = {429: 2, 500: 1, 503: 1}  # 429 retries once; 5xx never retries
    for status, expected_sends in cases.items():
        def send_fn(method, url, headers, body, _status=status):
            return {"status": _status, "headers": {}, "body": "whatever"}

        rec = from_url("https://h/x?id=1", source="gau")
        recorder_sent = []
        def wrapped(method, url, headers, body, _s=send_fn):
            recorder_sent.append(url)
            return _s(method, url, headers, body)

        rows = probe_corpus([rec], send_fn=wrapped, scope_gate=_AllowGate())
        assert rows[0]["live"] is False, status
        # No baseline request is ever sent -- only the liveness leg (+ one
        # 429 retry), never a 3rd (baseline) request.
        assert len(recorder_sent) == expected_sends, (status, recorder_sent)


def test_non_int_status_is_treated_as_not_live():
    def send_fn(method, url, headers, body):
        return {"status": "404", "headers": {}, "body": "weird"}

    rec = from_url("https://h/x?id=1", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is False


# --- Finding 4 / 7: host authority variants must share one cap/pacer key ---

def test_host_authority_variants_share_one_cap_bucket_and_pacer_key():
    recs = [
        from_url("https://h.test/a?id=1", source="gau"),
        from_url("https://H.TEST/a?id=1", source="gau"),
        from_url("https://h.test:443/a?id=1", source="gau"),
        from_url("https://user@h.test/a?id=1", source="gau"),
        from_url("https://h.test./a?id=1", source="gau"),
    ]
    recorder = _recorder()
    spy_pacer = _SpyPacer()
    rows = probe_corpus(recs, send_fn=recorder, scope_gate=_AllowGate(), pacer=spy_pacer, cap=1)
    # All 5 variants are the same real host -> cap=1 must bound the TOTAL
    # rows for that host, not allow each spelling its own budget.
    assert len(rows) == 1
    assert len(set(spy_pacer.hosts)) == 1


# --- Finding 5 / 13: param_echo must not fire on incidental substrings ---

def test_param_echo_does_not_fire_on_incidental_numeric_value_match():
    def send_fn(method, url, headers, body):
        if "?" in url:  # probe leg (marker in query, not archived "1")
            return {"status": 200, "headers": {}, "body": "<html>results: 1 item</html>"}
        return {"status": 200, "headers": {}, "body": "<html>no results</html>"}

    rec = from_url("https://h/search?id=1", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["param_echo"] is False


def test_param_echo_does_not_fire_on_param_name_as_html_attribute_substring():
    def send_fn(method, url, headers, body):
        if "?" in url:
            return {"status": 200, "headers": {}, "body": "<div class='video hidden'>"}
        return {"status": 200, "headers": {}, "body": "<div>"}

    rec = from_url("https://h/search?id=zzz", source="gau")
    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["param_echo"] is False


# --- Finding 6 / 10: a transport/egress refusal must not read as dead or live ---

def test_transport_exception_is_distinguished_from_a_dead_response():
    def raising_send_fn(method, url, headers, body):
        raise TimeoutError("no route to host")

    rec = from_url("https://h/x?id=1", source="gau")
    rows = probe_corpus([rec], send_fn=raising_send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is False
    assert rows[0]["refused"] is not None
    assert "transport" in rows[0]["refused"]


def test_sender_refused_marker_is_not_phantom_live():
    def send_fn(method, url, headers, body):
        return {"status": 0, "headers": {}, "body": "", "refused": "egress-leak"}

    rec = from_url("https://h/x?id=1", source="gau")
    sent = []

    def recording(method, url, headers, body, _s=send_fn):
        sent.append(url)
        return _s(method, url, headers, body)

    rows = probe_corpus([rec], send_fn=recording, scope_gate=_AllowGate())
    assert rows[0]["live"] is False
    assert rows[0]["refused"] == "egress-leak"
    assert len(sent) == 1               # no baseline fired for a phantom-live row


# --- Finding 8: a non-str query-param name must not raise or lose later rows ---

def test_non_str_query_param_name_does_not_raise_and_later_rows_still_come_back():
    bad = RequestRecord(method="GET", url="https://h/bad", query_params={1: "x"}, source="gau")
    good = from_url("https://h/good?id=1", source="gau")
    rows = probe_corpus([bad, good], send_fn=_recorder(), scope_gate=_AllowGate())
    assert len(rows) == 2
    # Order isn't pinned (the per-host cap reordering may move either record
    # first) — what matters is neither one was lost to the TypeError a non-str
    # param name used to raise.
    assert {id(r["record"]) for r in rows} == {id(bad), id(good)}


# --- Finding 11: a non-GET / authed record must not be killed by an anon-GET 404 ---

def test_post_json_body_record_survives_an_anonymous_get_404():
    rec = from_capture(
        {"method": "POST", "url": "https://h/api/transfer",
         "headers": {"Content-Type": "application/json"},
         "body": '{"amount": 1, "to": "x"}'},
        source="replay",
    )

    def send_fn(method, url, headers, body):
        return {"status": 404, "headers": {}, "body": "Cannot GET /api/transfer"}

    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is True


def test_authed_capture_record_survives_an_anonymous_get_404():
    rec = from_capture(
        {"method": "GET", "url": "https://h/account/settings", "auth_level": "authed"},
        source="crawl",
    )

    def send_fn(method, url, headers, body):
        return {"status": 404, "headers": {}, "body": "not found"}

    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is True


def test_anonymous_get_record_still_treats_404_as_dead():
    rec = from_url("https://h/dead", source="gau")

    def send_fn(method, url, headers, body):
        return {"status": 404, "headers": {}, "body": "not found"}

    rows = probe_corpus([rec], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["live"] is False


# --- Finding 12: the per-host cap must not be a value-blind harvest-order prefix ---

def test_per_host_cap_keeps_a_matched_param_record_over_arbitrary_junk_prefix():
    junk = [from_url(f"https://h/junk{i}?zzz={i}", source="gau") for i in range(50)]
    interesting = from_url("https://h/sso?redirect_uri=https://evil.test", source="gau")
    recs = junk + [interesting]
    rows = probe_corpus(recs, send_fn=_recorder(), scope_gate=_AllowGate(), cap=5)
    assert interesting in [r["record"] for r in rows]


# --- Finding 15: the probe must never replay the archived (possibly malicious) value ---

def test_probe_sends_the_synthetic_marker_not_the_archived_value():
    rec = from_url(
        "https://h/go?next=http://attacker.tld/x&q=<script>alert(1)</script>",
        source="gau",
    )
    recorder = _recorder()
    probe_corpus([rec], send_fn=recorder, scope_gate=_AllowGate())
    probe_sent_url = recorder.sent[0]
    assert "attacker.tld" not in probe_sent_url
    assert "<script>" not in probe_sent_url
    assert _PROBE_MARKER in probe_sent_url


# --- Task 5 round-1 finding #12: header-only reflection (blind open-redirect
# via Location) must count as param_echo too, not just body reflection ---

def test_param_echo_is_true_on_location_header_reflection_alone():
    def send_fn(method, url, headers, body):
        if "baseline" in url:
            return {"status": 302, "headers": {"Location": "/home"}, "body": ""}
        # The marker lands in the redirect target, never in the body --
        # a blind open-redirect's whole signal lives in Location.
        return {"status": 302, "headers": {"Location": f"https://x/{_PROBE_MARKER}"}, "body": ""}

    rec = from_url("https://h/go?next=1", source="gau")
    # _probe_url only appends the drop_query marker param on the real probe,
    # so route by presence of a query string to tell probe from baseline.
    def routed_send_fn(method, url, headers, body):
        return send_fn(method, "baseline" if "?" not in url else url, headers, body)

    rows = probe_corpus([rec], send_fn=routed_send_fn, scope_gate=_AllowGate())
    assert rows[0]["param_echo"] is True


def test_param_echo_is_false_when_baseline_location_already_carries_the_marker():
    def routed_send_fn(method, url, headers, body):
        loc = f"https://x/{_PROBE_MARKER}"  # present on both -> no signal
        return {"status": 302, "headers": {"Location": loc}, "body": ""}

    rec = from_url("https://h/go?next=1", source="gau")
    rows = probe_corpus([rec], send_fn=routed_send_fn, scope_gate=_AllowGate())
    assert rows[0]["param_echo"] is False
