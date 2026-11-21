"""Orchestrator wiring for the well-known / redirect-param recon seeder
(`_wellknown_seed_surface`): fetch is scope-gated + injectable, the seeded
items fold into the same seed-surface worklist the js/openapi/nxdomain seeds
do, every failure path degrades to None (fingerprint surface only), and the
network seam NEVER follows a redirect (scope-escape + false-liveness guard)."""
from __future__ import annotations

import urllib.request

from amaterasu.agent import orchestrator as orch


def _http(live_paths):
    def fn(url):
        for p in live_paths:
            if p in url:
                return {"status": 200, "body": "secret=1\n",
                        "content_type": "text/plain"}
        return {"status": 404, "body": "", "content_type": "text/html"}
    return fn


def test_wellknown_seed_folds_into_worklist(tmp_path):
    seed = orch._wellknown_seed_surface(
        "example.com", apex_dir=tmp_path, in_scope=["example.com"],
        out_scope=[], http_fn=_http(["/.env", "/login"]),
        base_url="https://example.com")
    assert seed, "expected well-known-seeded surface items"
    assert all(it["source"] == "wellknown-probe" for it in seed)
    classes = {it["vuln_class"] for it in seed}
    assert "info-disclosure" in classes
    assert "open-redirect" in classes


def test_wellknown_seed_scope_gated_fail_closed(tmp_path):
    # in_scope does NOT cover the apex -> ScopeGate denies every url -> nothing
    # is fetched and nothing is seeded.
    def fetch(url):
        raise AssertionError("must not fetch an out-of-scope url")
    seed = orch._wellknown_seed_surface(
        "evil.example.com", apex_dir=tmp_path, in_scope=["only.other.com"],
        out_scope=[], http_fn=fetch, base_url="https://evil.example.com")
    assert seed is None


def test_wellknown_seed_fail_open_no_hits(tmp_path):
    seed = orch._wellknown_seed_surface(
        "example.com", apex_dir=tmp_path, in_scope=["example.com"],
        out_scope=[], http_fn=_http([]), base_url="https://example.com")
    assert seed is None


def test_cli_flag_default_on():
    # The flag exists and defaults ON (mirror --no-nxdomain-probe / --no-openapi-mine).
    ns = orch._build_parser().parse_args(["example.com", "--scope", "x"])
    assert ns.wellknown_probe is True


def test_cli_flag_turns_off():
    ns = orch._build_parser().parse_args(
        ["example.com", "--scope", "x", "--no-wellknown-probe"])
    assert ns.wellknown_probe is False


# ── fix #1: the network seam must NEVER follow a redirect ─────────────────────

def test_noredirect_handler_returns_none():
    """`_NoRedirect.redirect_request` returning None makes urllib NOT follow the
    3xx -- the response comes back as its own status, so the Location is never
    fetched (no scope-escape) and a /.env that 302s to /login reads as a 3xx, not
    a bogus 'live' 200."""
    h = orch._NoRedirect()
    out = h.redirect_request(
        None, None, 302, "Found",
        {"Location": "https://evil.attacker.example/pwn"},
        "https://evil.attacker.example/pwn")
    assert out is None


def test_wellknown_opener_has_no_following_redirect_handler():
    """The opener the well-known GET uses installs the no-op redirect handler, so
    a 3xx is returned rather than chased to an unscoped Location."""
    opener = orch._wellknown_opener("https://example.com/.env")
    assert any(isinstance(h, orch._NoRedirect) for h in opener.handlers), \
        "the opener must carry the no-follow redirect handler"
    # a loopback target goes direct; a public one over the egress proxy. Either
    # way a ProxyHandler is present and the redirect handler never follows.
    assert any(isinstance(h, urllib.request.HTTPRedirectHandler) and isinstance(h, orch._NoRedirect)
               for h in opener.handlers)


def test_wellknown_opener_loopback_goes_direct(monkeypatch):
    """A loopback --target-base with egress off (the eval harness) can't be
    reached through the egress proxy, so its opener has an EMPTY ProxyHandler
    (direct) -- same switch loopback_host_egress makes for the recon runner and
    replay send_fn. The egress ProxyHandler is otherwise preserved verbatim."""
    monkeypatch.setenv("AMATERASU_EGRESS", "off")
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://127.0.0.1:3000")
    lo = orch._wellknown_opener("http://127.0.0.1:3000/.env")
    active = [h for h in lo.handlers
              if isinstance(h, urllib.request.ProxyHandler) and h.proxies]
    assert active == [], "loopback+egress-off must go direct (no active proxy)"
    # and the no-follow redirect handler is present in BOTH modes.
    assert any(isinstance(h, orch._NoRedirect) for h in lo.handlers)


def test_wellknown_opener_public_target_keeps_egress_proxy(monkeypatch):
    """A real (non-loopback) target keeps the egress ProxyHandler -- the host has
    NO VPN, so the GET must route over the proxy (fix #1 preserved it verbatim)."""
    monkeypatch.delenv("AMATERASU_EGRESS", raising=False)
    pub = orch._wellknown_opener("https://example.com/.env")
    active = [h for h in pub.handlers
              if isinstance(h, urllib.request.ProxyHandler) and h.proxies]
    assert active, "a public target must route over the egress proxy"
    assert any(isinstance(h, orch._NoRedirect) for h in pub.handlers)


# ── fix #5: the open-redirect battery executor REPLACES (not appends) ─────────

def test_open_redirect_executor_injects_param_cleanly():
    """A seeded redirect item carries a CLEAN url (no pre-filled marker), so the
    battery executor injects its payload as a single `?<param>=<payload>` instead
    of a duplicate `?<param>=marker&<param>=<payload>`. VERDICT: the executor
    APPENDS a `?param=` onto the scenario url, which is why the seeder must NOT
    pre-fill the marker value (fix #5)."""
    from amaterasu.agent import wellknown_seed as ws
    from amaterasu.agent.battery.executor import Scenario, _inject
    from amaterasu.agent.battery.oracle import OracleSpec

    item = ws._redirect_item("https://example.com/login", "example.com", "/login", "next")
    assert ws._MARKER not in item["url"]      # clean seed url

    sc = Scenario(
        template_id="open-redirect-param", vuln_class="open-redirect",
        tier="strong", method="GET", url=item["url"], inject_at="param",
        oracle=OracleSpec(type="header", expect="location-to-marker"),
        param=item["param"])
    _method, url, _headers, _body = _inject(sc, "https://evil.example/")
    assert url.count("next=") == 1, f"param must appear exactly once, got {url!r}"
    assert ws._MARKER not in url, "the liveness marker must never reach the send"
    # the payload is percent-encoded by `_inject`; accept any encoding of it.
    from urllib.parse import unquote
    assert "evil.example" in unquote(url), f"the payload must be injected, got {url!r}"
