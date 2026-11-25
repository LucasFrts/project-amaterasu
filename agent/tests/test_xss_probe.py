from amaterasu.agent import xss_probe as xp


class _Gate:
    def allows(self, url):  # permissive scope gate for these unit tests
        return True


class _DenyGate:
    def allows(self, url):
        return False


def _send_fn_unused(method, url, headers, body):  # must NOT be called on skip paths
    raise AssertionError("send_fn called on a skip path")


def test_is_xss_matches_family():
    assert xp._is_xss("XSS") is True
    assert xp._is_xss("reflected-xss") is True
    assert xp._is_xss("cross-site-scripting") is True
    assert xp._is_xss("sqli") is False
    assert xp._is_xss("") is False


def test_injection_point_prefers_declared_param():
    assert xp._injection_point("https://h.t/x?a=1&b=2", "b") == ("query", "b")


def test_injection_point_falls_back_to_first_query_param():
    assert xp._injection_point("https://h.t/x?a=1&b=2", None) == ("query", "a")


def test_injection_point_none_without_param_or_query():
    assert xp._injection_point("https://h.t/x", None) is None


def test_injection_point_sole_path_placeholder_without_declared_param():
    assert xp._injection_point("https://h.t/products/{id}/reviews", None) == ("path", "id")


def test_injection_point_declared_param_matching_path_placeholder():
    assert xp._injection_point("https://h.t/products/{id}?a=1", "id") == ("path", "id")


def test_injection_point_declared_param_wins_over_ambiguous_path_placeholders():
    # Two path placeholders with no declared match -> no unambiguous path pick,
    # falls back to query rather than guessing which placeholder to probe.
    assert xp._injection_point("https://h.t/x/{a}/y/{b}?q=1", None) == ("query", "q")


def test_probe_url_replaces_existing_param():
    url = xp._probe_url("https://h.t/x?a=1&b=2", "query", "b", "MARK")
    assert "b=MARK" in url and "a=1" in url


def test_probe_url_appends_missing_param():
    url = xp._probe_url("https://h.t/x", "query", "q", "MARK")
    assert "q=MARK" in url


# --- fragment-query (hash-routed SPA) injection -----------------------------
# A hash-router SPA (the dominant SPA routing style) only ever reads
# `location.hash`, never `location.search` -- a candidate whose param gets
# injected into the REAL query (before `#`) builds a URL the router never
# parses, so the DOM oracle never observes execution: a guaranteed false
# negative. `_injection_point`/`_probe_url` must be fragment-aware so the
# marker lands INSIDE the fragment for a route-shaped fragment.

def test_injection_point_picks_fragment_query_for_hash_route():
    assert xp._injection_point("http://h.test/#/search", "q") == ("fragment_query", "q")


def test_injection_point_still_prefers_real_query_when_param_already_there():
    # unchanged behavior: a param that's already a REAL query key stays on
    # the "query" kind even if the url also carries an unrelated fragment.
    assert xp._injection_point("http://h.test/x?q=1#/search", "q") == ("query", "q")


def test_probe_url_injects_into_fragment_for_fragment_query_kind():
    url = xp._probe_url("http://h.test/#/search", "fragment_query", "q", "MARKER")
    assert url == "http://h.test/#/search?q=MARKER"


def test_probe_url_fragment_query_replaces_existing_fragment_value():
    url = xp._probe_url("http://h.test/#/search?q=1", "fragment_query", "q", "MARKER")
    assert url == "http://h.test/#/search?q=MARKER"


def test_probe_url_fragment_query_leaves_real_query_untouched():
    url = xp._probe_url("http://h.test/x?a=1#/search", "fragment_query", "q", "MARKER")
    assert "a=1" in url and "q=MARKER" in url
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    assert parts.query == "a=1"
    assert parts.fragment == "/search?q=MARKER"


def test_plain_query_route_unaffected_by_fragment_awareness():
    # byte-identical pre-existing behavior for a non-fragment candidate
    # (the server-body xss_check relies on this).
    assert xp._injection_point("http://h.test/path?q=", "q") == ("query", "q")
    url = xp._probe_url("http://h.test/path?q=", "query", "q", "MARKER")
    assert url == "http://h.test/path?q=MARKER"


# --- server-body probe is fenced off the fragment_query kind ---------------
# `_injection_point`/`_probe_url` are shared by `xss_check` (server-body) and
# `xss_dom_oracle.xss_dom_check` (live browser). A server NEVER sees a URL
# fragment, so `fragment_query` must be reachable ONLY via the DOM oracle;
# `xss_check`/`skip_reason` fence it by probing the fragment-less URL.

def test_server_body_probe_ignores_fragment_injects_into_real_query():
    captured = {}

    def send_fn(method, url, headers, body):
        captured["url"] = url
        return {"status": 200, "headers": {"content-type": "text/html"}, "body": ""}

    class Gate:
        def allows(self, url):
            return True

    cand = {"vuln_class": "xss", "url": "http://h.test/page?q=1#frag", "param": "q"}
    res = xp.xss_check(cand, scope_gate=Gate(), send_fn=send_fn)
    assert res is not None
    probe_url = captured["url"]
    from urllib.parse import urlsplit
    parts = urlsplit(probe_url)
    assert "q=" in parts.query and parts.query != "q=1"  # marker replaced the real query
    assert parts.fragment == ""  # never touched/re-added


def test_server_body_probe_fragment_only_param_is_a_clean_skip():
    # no declared param, and the ONLY key anywhere on this URL lives inside
    # the fragment's own query -- a server never sees it, so this must read
    # as a clean skip, not a silent "will run" that then quietly misses.
    cand = {"vuln_class": "xss", "url": "http://h.test/page#/search?q=1"}
    assert xp.skip_reason(cand, send_fn=lambda *a: None) == "no_injection_point"

    def _unused(*a):
        raise AssertionError("send_fn called despite no_injection_point")

    class Gate:
        def allows(self, url):
            return True

    assert xp.xss_check(cand, scope_gate=Gate(), send_fn=_unused) is None


def test_probe_url_substitutes_path_placeholder_percent_encoded():
    url = xp._probe_url("https://h.t/products/{id}/reviews", "path", "id", '"><xss-MARK>')
    assert "{id}" not in url
    assert "/products/%22%3E%3Cxss-MARK%3E/reviews" in url


def test_skip_reason_no_transport():
    assert xp.skip_reason({"vuln_class": "xss", "url": "https://h.t/x?a=1"},
                          send_fn=None) == "no_transport"


def test_skip_reason_not_xss():
    assert xp.skip_reason({"vuln_class": "sqli", "url": "https://h.t/x?a=1"},
                          send_fn=_send_fn_unused) == "not_xss"


def test_skip_reason_no_url():
    assert xp.skip_reason({"vuln_class": "xss", "url": ""},
                          send_fn=_send_fn_unused) == "no_url"


def test_skip_reason_no_injection_point():
    assert xp.skip_reason({"vuln_class": "xss", "url": "https://h.t/x"},
                          send_fn=_send_fn_unused) == "no_injection_point"


def test_skip_reason_runs_when_param_and_transport_present():
    assert xp.skip_reason({"vuln_class": "xss", "url": "https://h.t/x?a=1"},
                          send_fn=_send_fn_unused) is None
    assert xp.skip_reason({"vuln_class": "xss", "url": "https://h.t/x", "param": "q"},
                          send_fn=_send_fn_unused) is None


def test_xss_check_none_for_non_xss_class():
    assert xp.xss_check({"vuln_class": "sqli", "url": "https://h.t/x?a=1"},
                        scope_gate=_Gate(), send_fn=_send_fn_unused) is None


def test_xss_check_none_without_injection_point():
    assert xp.xss_check({"vuln_class": "xss", "url": "https://h.t/x"},
                        scope_gate=_Gate(), send_fn=_send_fn_unused) is None


def test_xss_check_reflected_true_when_marker_round_trips_unescaped():
    captured = {}

    def send_fn(method, url, headers, body):
        captured["url"] = url
        from urllib.parse import parse_qsl, urlsplit
        raw_param = dict(parse_qsl(urlsplit(url).query))["a"]
        # Echo the payload straight back, unescaped — a vulnerable app's behavior.
        return {"status": 200, "headers": {}, "body": f"<div>{raw_param}</div>"}

    cand = {"vuln_class": "xss", "url": "https://h.t/search?a=1"}
    out = xp.xss_check(cand, scope_gate=_Gate(), send_fn=send_fn)
    assert out is not None
    assert out["ran"] is True
    assert out["reflected"] is True
    assert out["escaped"] is False


def test_xss_check_escaped_true_when_marker_html_encoded():
    def send_fn(method, url, headers, body):
        from urllib.parse import parse_qsl, urlsplit
        raw = dict(parse_qsl(urlsplit(url).query))["a"]
        encoded = raw.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
        return {"status": 200, "headers": {}, "body": f"<div>{encoded}</div>"}

    cand = {"vuln_class": "xss", "url": "https://h.t/search?a=1"}
    out = xp.xss_check(cand, scope_gate=_Gate(), send_fn=send_fn)
    assert out["reflected"] is False
    assert out["escaped"] is True


def test_xss_check_neither_when_marker_absent():
    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "<div>no trace here</div>"}

    cand = {"vuln_class": "xss", "url": "https://h.t/search?a=1"}
    out = xp.xss_check(cand, scope_gate=_Gate(), send_fn=send_fn)
    assert out["reflected"] is False
    assert out["escaped"] is False


def test_xss_check_none_when_out_of_scope():
    out = xp.xss_check({"vuln_class": "xss", "url": "https://h.t/x?a=1"},
                       scope_gate=_DenyGate(), send_fn=_send_fn_unused)
    assert out is None


def test_xss_check_never_raises_on_send_fn_exception():
    def boom(method, url, headers, body):
        raise RuntimeError("network exploded")

    out = xp.xss_check({"vuln_class": "xss", "url": "https://h.t/x?a=1"},
                       scope_gate=_Gate(), send_fn=boom)
    assert out is None


def test_xss_check_reflected_true_for_unresolved_path_placeholder():
    # The exact gap a real eval run hit: hunt leaves a lead URL still
    # templated (never substituted a real id) with no query string at all.
    def send_fn(method, url, headers, body):
        from urllib.parse import unquote, urlsplit
        segment = urlsplit(url).path.split("/")[2]
        return {"status": 200, "headers": {}, "body": f"<div>{unquote(segment)}</div>"}

    cand = {"vuln_class": "xss", "url": "https://h.t/products/{id}/reviews"}
    out = xp.xss_check(cand, scope_gate=_Gate(), send_fn=send_fn)
    assert out is not None
    assert out["ran"] is True
    assert out["reflected"] is True
    assert "{id}" not in out["probe_url"]


def test_xss_check_uses_declared_param_not_first_query_param():
    seen = {}

    def send_fn(method, url, headers, body):
        seen["url"] = url
        return {"status": 200, "headers": {}, "body": ""}

    cand = {"vuln_class": "xss", "url": "https://h.t/x?a=1&b=2", "param": "b"}
    xp.xss_check(cand, scope_gate=_Gate(), send_fn=send_fn)
    from urllib.parse import parse_qsl, urlsplit
    q = dict(parse_qsl(urlsplit(seen["url"]).query))
    assert q["a"] == "1"           # untouched
    # the declared param got the marker payload (battery shape may vary — the
    # empty body reflects nothing, so the loop exhausts to the last breakout)
    assert "xss-" in q["b"]


# ---------------------------------------------------------------------------
# Slice 3: response-context awareness (Content-Type -> html_context)
# ---------------------------------------------------------------------------
from urllib.parse import unquote


def _echo_send(ctype):
    """Reflect the (decoded) request URL into the body so the raw marker appears,
    with the given Content-Type (None = header absent)."""
    def fn(method, url, headers, body):
        hdrs = {"Content-Type": ctype} if ctype else {}
        return {"status": 200, "headers": hdrs, "body": unquote(url)}
    return fn


def _xss_cand():
    return {"vuln_class": "xss", "url": "https://h.t/x?q=1", "param": "q"}


def test_xss_check_html_context_true():
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=_echo_send("text/html; charset=utf-8"))
    assert v["reflected"] is True
    assert v["html_context"] is True
    assert "text/html" in v["content_type"]


def test_xss_check_json_not_html_context():
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=_echo_send("application/json"))
    assert v["reflected"] is True
    assert v["html_context"] is False


def test_xss_check_content_type_absent():
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=_echo_send(None))
    assert v["reflected"] is True
    assert v["html_context"] is False


# ---------------------------------------------------------------------------
# filter-bypass marker battery (context-varied breakout escalation)
# ---------------------------------------------------------------------------
def test_marker_battery_ordered_nonempty_unique_inert():
    b = xp._marker_battery("amaXYZ")
    assert len(b) >= 4
    payloads = [e["payload"] for e in b]
    assert len(payloads) == len(set(payloads)), "no duplicate markers"
    assert all(e.get("label") and e.get("payload") for e in b)
    # every entry ends in the SAME inert, non-executing custom-element marker
    assert all(e["payload"].endswith("<xss-amaXYZ>") for e in b)


def test_marker_battery_carries_context_varied_breakouts():
    joined = "\n".join(e["payload"] for e in xp._marker_battery("m"))
    assert '">' in joined                 # double-quote attribute break
    assert "'>" in joined                 # single-quote attribute break
    assert "</textarea>" in joined        # rawtext breakout
    assert "</title>" in joined or "--!>" in joined   # rawtext / comment breakout


def test_xss_check_stops_at_first_executable_baseline():
    # plain html reflection: the baseline (attr-dq) already reaches an executable
    # context, so the battery stops at attempt 1.
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=_wrap_send("text/html"))
    assert v["executable_context"] is True
    assert v["attempts"] == 1
    assert v["payload_label"] == "attr-dq"


def test_xss_check_escalates_breakout_out_of_textarea():
    # The reflection lands INSIDE a <textarea>: the baseline marker is inert, but
    # the </textarea>-prefixed breakout closes it and becomes executable. The
    # battery must escalate and confirm via that vector.
    send = _wrap_send("text/html", pre="<textarea>", post="</textarea>")
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=send)
    assert v["executable_context"] is True
    assert v["payload_label"] == "rawtext-textarea"
    assert v["attempts"] >= 2              # baseline(s) were inert first


def test_xss_check_battery_exhausts_when_escaped():
    # An app that HTML-encodes < and > escapes every breakout: nothing reflects
    # unescaped, the battery exhausts, and the LAST verdict is surfaced (escaped).
    def esc_send(method, url, headers, body):
        decoded = unquote(url)
        enc = decoded.replace("<", "&lt;").replace(">", "&gt;")
        return {"status": 200, "headers": {"Content-Type": "text/html"}, "body": enc}
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=esc_send)
    assert v is not None and v["ran"] is True
    assert v["reflected"] is False and v["escaped"] is True
    assert v["executable_context"] is False
    assert v["attempts"] == len(xp._marker_battery("x"))   # tried the whole battery


def _wrap_send(ctype, pre="", post=""):
    """Reflect the decoded request URL into a body wrapped by pre/post (to place the
    marker inside an inert container like <textarea> or an HTML comment)."""
    def fn(method, url, headers, body):
        hdrs = {"Content-Type": ctype} if ctype else {}
        return {"status": 200, "headers": hdrs, "body": pre + unquote(url) + post}
    return fn


def test_xss_check_executable_context_plain_html():
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=_wrap_send("text/html"))
    assert v["reflected"] is True and v["html_context"] is True
    assert v["executable_context"] is True


def test_xss_check_textarea_escaping_breakout_stays_inert():
    # FP GUARD: reflection sits in a <textarea> AND the app escapes any
    # `</textarea>` in the input (so the breakout cannot close it). No battery
    # vector round-trips into an executable context -> never a confirmation.
    def send(method, url, headers, body):
        decoded = unquote(url)
        safe = decoded.replace("</textarea>", "&lt;/textarea&gt;")
        return {"status": 200, "headers": {"Content-Type": "text/html"},
                "body": "<textarea>" + safe + "</textarea>"}
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=send)
    assert v["executable_context"] is False   # breakout escaped -> stays inert


def test_xss_check_breaks_out_of_comment():
    # Reflection lands inside an HTML comment: the baseline marker is inert, but
    # the `--!>` comment-close breakout escapes it -> executable. The battery
    # escalates and confirms via the comment vector.
    send = _wrap_send("text/html", pre="<!-- ", post=" -->")
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=send)
    assert v["executable_context"] is True
    assert v["payload_label"] == "comment"


def test_xss_check_comment_escaping_breakout_stays_inert():
    # FP GUARD: reflection in a comment AND the app neutralizes any comment-close
    # sequence in the input -> no breakout reaches an executable context.
    def send(method, url, headers, body):
        decoded = unquote(url)
        safe = decoded.replace("--!>", "--&gt;").replace("-->", "--&gt;")
        return {"status": 200, "headers": {"Content-Type": "text/html"},
                "body": "<!-- " + safe + " -->"}
    v = xp.xss_check(_xss_cand(), scope_gate=_Gate(), send_fn=send)
    assert v["executable_context"] is False   # breakout escaped -> stays inert


# ---------------------------------------------------------------------------
# request-body-field injection (api-only / stored XSS)
# ---------------------------------------------------------------------------
import json as _json


def _body_cand(method="POST", field="comment", ctype=None):
    c = {"vuln_class": "xss", "url": "https://h.t/api/reviews",
         "method": method, "body_field": field}
    if ctype:
        c["content_type"] = ctype
    return c


def _echo_body_send(ctype="text/html"):
    """Reflect the REQUEST BODY's target field value into an HTML response."""
    def fn(method, url, headers, body):
        try:
            val = "".join(str(v) for v in _json.loads(body).values())
        except Exception:
            val = str(body or "")
        return {"status": 200, "headers": {"Content-Type": ctype},
                "body": "<div>" + val + "</div>"}
    return fn


def test_body_lead_detected():
    assert xp._body_lead(_body_cand()) == ("POST", "comment")
    assert xp._body_lead(_body_cand(method="GET")) is None   # not mutating
    assert xp._body_lead({"vuln_class": "xss", "url": "x"}) is None  # no field


def test_skip_reason_allows_body_lead_without_url_param():
    # bare path, no query param — a URL lead would be no_injection_point, but a
    # body lead injects into the body, so it is runnable.
    assert xp.skip_reason(_body_cand(), send_fn=lambda *a: None) is None


def test_xss_check_body_injection_confirms_reflection():
    v = xp.xss_check(_body_cand(), scope_gate=_Gate(), send_fn=_echo_body_send(), confirm=True)
    assert v is not None and v["ran"] is True
    assert v["reflected"] is True and v["html_context"] is True
    assert v["executable_context"] is True


def test_xss_check_body_injection_uses_json_by_default():
    seen = {}
    def fn(method, url, headers, body):
        seen["method"] = method
        seen["ctype"] = {k.lower(): v for k, v in (headers or {}).items()}.get("content-type")
        seen["body"] = body
        return {"status": 200, "headers": {"Content-Type": "text/html"},
                "body": "<div>" + str(body) + "</div>"}
    xp.xss_check(_body_cand(field="title"), scope_gate=_Gate(), send_fn=fn, confirm=True)
    assert seen["method"] == "POST"
    assert "application/json" in (seen["ctype"] or "")
    assert "title" in seen["body"] and "xss-" in seen["body"]


def test_xss_check_body_injection_form_encoded():
    seen = {}
    def fn(method, url, headers, body):
        seen["ctype"] = {k.lower(): v for k, v in (headers or {}).items()}.get("content-type")
        seen["body"] = body
        return {"status": 200, "headers": {"Content-Type": "text/html"}, "body": str(body)}
    xp.xss_check(_body_cand(ctype="application/x-www-form-urlencoded"),
                 scope_gate=_Gate(), send_fn=fn, confirm=True)
    assert "x-www-form-urlencoded" in (seen["ctype"] or "")
    assert "comment=" in seen["body"]


def test_xss_check_body_injection_json_response_not_executable():
    # body echoed into a JSON (non-HTML) response is inert -> not executable.
    v = xp.xss_check(_body_cand(), scope_gate=_Gate(),
                     send_fn=_echo_body_send(ctype="application/json"), confirm=True)
    assert v["reflected"] is True and v["html_context"] is False
    assert v["executable_context"] is False


def test_xss_check_body_injection_refused_without_confirm_roe():
    # ROE GUARD: a body probe is a mutating POST (a write) — without confirm it
    # must NOT be sent (replay refuses it), so the autonomous validate path never
    # auto-writes to a real target. Returns None (nothing confirmed), no send.
    sent = {"n": 0}
    def fn(method, url, headers, body):
        sent["n"] += 1
        return {"status": 200, "headers": {"Content-Type": "text/html"},
                "body": "<div>" + str(body) + "</div>"}
    v = xp.xss_check(_body_cand(), scope_gate=_Gate(), send_fn=fn)   # confirm=False
    assert v is None
    assert sent["n"] == 0            # nothing was ever sent
