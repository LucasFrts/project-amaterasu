import json
from pathlib import Path

from amaterasu.agent import browser as B


# ── builders ──────────────────────────────────────────────────────────────────

def test_allowed_url_patterns_from_scope():
    pats = B.allowed_url_patterns(["t.com", "*.t.com", "!evil.t.com", ""])
    assert "https://t.com/*" in pats
    assert "https://*.t.com/*" in pats
    assert not any("evil" in p for p in pats)          # exclusions dropped


def test_launch_argv_has_egress_scope_profile_webrtc(tmp_path):
    argv = B.launch_argv("t.com", tmp_path / "t.com", ["t.com"],
                         headless=True, remote_debug_port=9333)
    joined = " ".join(argv)
    assert B.CDP_MCP_PIN in joined
    assert f"--proxyServer={B.BROWSER_PROXY_URL}" in joined
    assert "--allowedUrlPattern=https://*.t.com/*" in joined
    assert f"--userDataDir={tmp_path / 't.com' / 'chrome-profile'}" in joined
    assert "--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in joined
    assert "--no-usage-statistics" in joined
    assert "--headless" in argv
    assert "--remote-debugging-port=9333" in joined


def test_launch_argv_headful_and_no_scope_gate(tmp_path):
    argv = B.launch_argv("t.com", tmp_path / "t.com", ["t.com"],
                         headless=False, scope_gate=False)
    assert "--headless" not in argv
    assert not any(a.startswith("--allowedUrlPattern") for a in argv)


def test_attach_argv():
    argv = B.attach_argv(9333)
    assert argv[:2] == ["npx", B.CDP_MCP_PIN]
    assert "--browserUrl" in argv and "http://127.0.0.1:9333" in argv


# ── leak-test ─────────────────────────────────────────────────────────────────

def test_egress_leak_ok():
    assert B.egress_leak_ok("203.0.113.9", "198.51.100.1") is True
    assert B.egress_leak_ok("198.51.100.1", "198.51.100.1") is False   # == host
    assert B.egress_leak_ok("", "198.51.100.1") is False               # empty


def test_doctor_cli_ok(capsys, monkeypatch):
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn", lambda apex, apex_dir, pats: "203.0.113.9")
    rc = B.main(["doctor", "t.com"])
    assert rc == 0
    assert "OK" in capsys.readouterr().out


def test_doctor_cli_leak(capsys, monkeypatch):
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn", lambda apex, apex_dir, pats: "198.51.100.1")
    rc = B.main(["doctor", "t.com"])
    assert rc == 2
    assert "LEAK" in capsys.readouterr().out


def test_up_cli_launches_egress_proxied_headful_when_clean(monkeypatch, capsys):
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn", lambda apex, apex_dir, pats: "203.0.113.9")
    spawned = {}
    monkeypatch.setattr(B, "_SPAWN_FN", lambda argv: spawned.setdefault("argv", argv))
    monkeypatch.setattr(B, "_wait_for_cdp_ready", lambda port, **kw: True)  # no 20s poll
    rc = B.main(["up", "t.com", "--port", "9333"])
    assert rc == 0
    argv = spawned["argv"]
    assert argv[0] == B.CHROME_BIN
    assert f"--proxy-server={B.BROWSER_PROXY_URL}" in argv    # egress
    assert "--remote-debugging-port=9333" in argv
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in argv
    assert "--headless=new" not in argv                        # headful for manual login
    assert "capture t.com --name" in capsys.readouterr().out   # next-step hint


def test_up_cli_refuses_on_egress_leak(monkeypatch, capsys):
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn", lambda apex, apex_dir, pats: "198.51.100.1")  # == host
    spawned = {}
    monkeypatch.setattr(B, "_SPAWN_FN", lambda argv: spawned.setdefault("argv", argv))
    rc = B.main(["up", "t.com"])
    assert rc == 2
    assert "argv" not in spawned                               # fail-closed: did NOT launch
    assert "REFUS" in capsys.readouterr().out.upper()


def test_up_cli_override_launches_despite_leak(monkeypatch):
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn", lambda apex, apex_dir, pats: "198.51.100.1")
    spawned = {}
    monkeypatch.setattr(B, "_SPAWN_FN", lambda argv: spawned.setdefault("argv", argv))
    monkeypatch.setattr(B, "_wait_for_cdp_ready", lambda port, **kw: True)  # no 20s poll
    rc = B.main(["up", "t.com", "--i-know-egress-leaks"])
    assert rc == 0
    assert "argv" in spawned


# ── capture transform ─────────────────────────────────────────────────────────

def _requests():
    return [{"url": "https://app.t.com/api/me",
             "headers": {"cookie": "sid=abc; csrftok=T0K",
                         "authorization": "Bearer TOK", "x-csrf-token": "csrf1"}},
            {"url": "https://evil.io/x",
             "headers": {"cookie": "ad=no", "authorization": "Bearer LEAK"}}]


def test_capture_session_builds_authcontext():
    ctx = B.capture_session(_requests(), name="userA", origin_apex="t.com",
                            note="manual", created_at="2026-07-07T00:00:00Z")
    assert ctx["name"] == "userA" and ctx["origin_apex"] == "t.com"
    assert ctx["cookies"] == {"sid": "abc", "csrftok": "T0K"}   # in-scope Cookie header
    assert ctx["headers"]["authorization"] == "Bearer TOK"
    assert ctx["headers"]["x-csrf-token"] == "csrf1"
    assert "LEAK" not in str(ctx) and "ad" not in ctx["cookies"]  # out-of-scope dropped


def _cdp_cookies():
    # what CDP Storage.getCookies returns — present regardless of buffered traffic
    return [{"name": "sid", "value": "abc", "domain": ".t.com"},
            {"name": "sess", "value": "XYZ", "domain": "app.t.com"},
            {"name": "ga", "value": "1", "domain": ".google.com"},   # out of scope
            {"name": "", "value": "skip", "domain": ".t.com"}]        # nameless -> skip


def test_cookies_from_cdp_filters_in_scope():
    got = B._cookies_from_cdp(_cdp_cookies(), "t.com")
    assert got == {"sid": "abc", "sess": "XYZ"}   # google dropped, nameless dropped


def test_capture_session_uses_cdp_cookies_when_no_requests():
    # the 0-cookie bug: fresh MCP attach buffers no requests, but CDP still has cookies
    ctx = B.capture_session([], name="userA", origin_apex="t.com",
                            cdp_cookies=_cdp_cookies(), created_at="z")
    assert ctx["cookies"] == {"sid": "abc", "sess": "XYZ"}


def test_capture_session_merges_cdp_and_request_cookies():
    ctx = B.capture_session(_requests(), name="userA", origin_apex="t.com",
                            cdp_cookies=[{"name": "extra", "value": "E", "domain": ".t.com"}],
                            created_at="z")
    # request-derived (sid/csrftok) + CDP-derived (extra), out-of-scope still dropped
    assert ctx["cookies"] == {"sid": "abc", "csrftok": "T0K", "extra": "E"}
    assert "LEAK" not in str(ctx)


def test_save_capture_roundtrips(tmp_path):
    ctx = B.capture_session([], name="userA", origin_apex="t.com",
                            created_at="2026-07-07T00:00:00Z")
    from amaterasu.agent import session as S
    p = B.save_capture(tmp_path / "t.com", ctx)
    assert p == (tmp_path / "t.com" / "sessions" / "userA.json")
    assert S.load(tmp_path / "t.com", "userA")["cookies"] == {}


# ── chrome-devtools-mcp text parsers ──────────────────────────────────────────

def test_parse_network_list():
    txt = ("## Network requests\nShowing 1-3 of 3\n"
           "reqid=2 GET https://t.com/a [200]\n"
           "reqid=4 GET https://t.com/b [200]\n")
    assert B.parse_network_list(txt) == [2, 4]


def test_parse_network_request_headers():
    txt = ("## Request https://app.t.com/cookies\nStatus: 200\n"
           "### Request Headers\n"
           "- :method:GET\n"
           "- cookie:sid=abc123; csrftok=T0K\n"
           "- authorization:Bearer X\n"
           "### Response Headers\n- date:now\n")
    got = B.parse_network_request(txt)
    assert got["url"] == "https://app.t.com/cookies"
    assert got["headers"]["cookie"] == "sid=abc123; csrftok=T0K"
    assert got["headers"]["authorization"] == "Bearer X"
    assert ":method" not in got["headers"]          # pseudo-header dropped


def test_parse_request_body_present():
    txt = ("## Request https://t.com/api/x\nStatus: 201\n"
           "### Request Headers\n- content-type:application/json\n"
           "### Request Body\n{\"email\":\"a@b.c\",\"password\":\"p\"}\n"
           "### Response Headers\n- date:now\n### Response Body\nok\n")
    assert B.parse_request_body(txt) == '{"email":"a@b.c","password":"p"}'
    got = B.parse_network_request(txt)
    assert got["body"] == '{"email":"a@b.c","password":"p"}'   # verbatim, unreduced
    assert got["headers"]["content-type"] == "application/json"
    assert B.parse_response_body(txt) == "ok"                  # resp unchanged


def test_parse_request_body_absent_or_malformed():
    txt = "## Request https://t.com/a\n### Request Headers\n- a:b\n### Response Body\nx\n"
    assert B.parse_request_body(txt) is None
    assert "body" not in B.parse_network_request(txt)
    for bad in (None, "", "### Request Body", "\x00\xff###", 123):
        assert B.parse_request_body(bad) is None
        B.parse_network_request(bad)


def test_cdp_get_request_threads_body():
    from amaterasu.agent.browser_backend import CDPBackend
    class L:
        def call(self, tool, args):
            return "## Request https://t.com/p\n### Request Body\nx=1\n"
    assert CDPBackend(L()).get_request(3)["body"] == "x=1"


def test_parse_network_rows():
    txt = ("## Network requests\nShowing 1-3 of 3\n"
           "reqid=2 GET https://t.com/a [200]\n"
           "reqid=4 POST https://t.com/api/x [201]\n"
           "reqid=5 GET https://t.com/b.js [200]\n")
    rows = B.parse_network_rows(txt)
    assert rows[0] == {"reqid": 2, "method": "GET", "url": "https://t.com/a", "status": 200}
    assert rows[1]["method"] == "POST" and rows[1]["status"] == 201
    assert [r["reqid"] for r in rows] == [2, 4, 5]


def test_parse_response_body():
    txt = ("## Request https://t.com/app.js\nStatus: 200\n"
           "### Request Headers\n- accept:*/*\n"
           "### Response Headers\n- content-type:application/javascript\n"
           "### Response Body\nvar API_KEY='AKIA123';\nconsole.log(1)\n")
    body = B.parse_response_body(txt)
    assert "AKIA123" in body and "console.log(1)" in body
    assert "content-type" not in body                # only the body section
    assert B.parse_response_body("no body here") == ""


def test_parse_current_url_from_root_web_area():
    snap = ('uid=1_0 RootWebArea "App" url="https://app.t.com/account"\n'
            '  uid=1_1 heading "Dashboard" level="1"\n'
            '  uid=1_3 link "Other" url="https://external.io/x"\n')
    assert B.parse_current_url(snap) == "https://app.t.com/account"


def test_parse_current_url_missing_root_returns_empty():
    assert B.parse_current_url("no root node here") == ""
    assert B.parse_current_url("") == ""


# ── MCP registry ──────────────────────────────────────────────────────────────

def test_mcp_registry_has_pinned_chrome():
    reg = json.loads(
        (Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json").read_text())
    chrome = reg["mcpServers"]["chrome"]
    joined = " ".join(chrome["args"])
    assert B.CDP_MCP_PIN in joined          # pinned
    assert "@latest" not in joined


def test_browser_proxy_defaults_to_the_pinned_egress_front(monkeypatch):
    """The browser mints cf_clearance; it must leave from the same stable exit the
    authed raw-HTTP paths use, or the captured cookie is 403'd on every replay."""
    import importlib
    from amaterasu.arsenal.egress.config import HAPROXY_PINNED_PORT
    monkeypatch.delenv("AMATERASU_BROWSER_PROXY", raising=False)
    import amaterasu.agent.browser as B
    importlib.reload(B)
    assert B.BROWSER_PROXY_URL == f"http://127.0.0.1:{HAPROXY_PINNED_PORT}"
    importlib.reload(B)


def test_browser_proxy_env_override_still_wins(monkeypatch):
    import importlib
    monkeypatch.setenv("AMATERASU_BROWSER_PROXY", "http://127.0.0.1:9999")
    import amaterasu.agent.browser as B
    importlib.reload(B)
    assert B.BROWSER_PROXY_URL == "http://127.0.0.1:9999"
    monkeypatch.delenv("AMATERASU_BROWSER_PROXY", raising=False)
    importlib.reload(B)


# --- live_marker derivation wiring (authed-session automation §4) ---------------
from amaterasu.agent import browser as _B, login_config as _LC, session as _S


def test_capture_session_live_marker_from_override(tmp_path):
    _LC.save(tmp_path, {"live_marker": "MyAccount#42"})
    ctx = _B.capture_session([], name="userA", origin_apex="t.com")
    ctx = _B.apply_live_marker(ctx, apex_dir=tmp_path, derived_candidates=["Log out"])
    assert ctx["live_marker"] == "MyAccount#42"


def test_capture_session_live_marker_from_derived(tmp_path):
    ctx = _B.capture_session([], name="userA", origin_apex="t.com")
    ctx = _B.apply_live_marker(ctx, apex_dir=tmp_path, derived_candidates=["", "Sign out"])
    assert ctx["live_marker"] == "Sign out"


def test_session_json_hand_set_marker_overrides_derived(tmp_path):
    _S.save(tmp_path, {"name": "userA", "origin_apex": "t.com",
                       "live_marker": "Hand#7", "live_marker_source": "manual"})
    ctx = _B.capture_session([], name="userA", origin_apex="t.com")
    ctx = _B.apply_live_marker(ctx, apex_dir=tmp_path, derived_candidates=["Sign out"])
    assert ctx["live_marker"] == "Hand#7"


def test_previously_derived_marker_in_session_json_is_not_an_override(tmp_path):
    _S.save(tmp_path, {"name": "userA", "origin_apex": "t.com",
                       "live_marker": "Old", "live_marker_source": "derived"})
    ctx = _B.capture_session([], name="userA", origin_apex="t.com")
    ctx = _B.apply_live_marker(ctx, apex_dir=tmp_path, derived_candidates=["Sign out"])
    assert ctx["live_marker"] == "Sign out"
