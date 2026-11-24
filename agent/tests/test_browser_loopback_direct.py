"""The chrome bundle already exempts a loopback --target-base from the egress
proxy (targeturl.materialize_chrome_bundle), but the two argv builders that
launch a browser for --crawl / agent-browser did not — so a crawl on the eval
target still went through haproxy, which cannot see the host's localhost:PORT
(measured: direct 200, via proxy 500) and hangs the pass.

The IP-leak guard for REAL targets is the other half of this: no exemption may
apply unless the run is BOTH loopback-based AND running with egress off."""
from __future__ import annotations

from pathlib import Path

import pytest

from amaterasu.agent import browser as B


@pytest.fixture
def loopback_run(monkeypatch):
    monkeypatch.setenv("AMATERASU_EGRESS", "off")
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")


@pytest.fixture
def real_run(monkeypatch):
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)


def _mcp(tmp_path):
    return B.launch_argv("localhost", Path(tmp_path), ["localhost"], headless=True)


def _chrome(tmp_path):
    return B.chrome_launch_argv("localhost", Path(tmp_path), ["localhost"],
                                headless=True, remote_debug_port=9333)


def test_loopback_launches_both_browsers_direct(loopback_run, tmp_path):
    assert not [a for a in _mcp(tmp_path) if a.startswith("--proxyServer=")]
    assert not [a for a in _chrome(tmp_path) if a.startswith("--proxy-server=")]


def test_real_target_keeps_the_proxy_on_both_browsers(real_run, tmp_path):
    assert [a for a in _mcp(tmp_path) if a.startswith("--proxyServer=")]
    assert [a for a in _chrome(tmp_path) if a.startswith("--proxy-server=")]


def test_loopback_base_without_egress_off_still_proxies(monkeypatch, tmp_path):
    # A loopback base on a run that is still egressing is NOT the eval case;
    # dropping the proxy there would be a real-IP exposure.
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    assert [a for a in _mcp(tmp_path) if a.startswith("--proxyServer=")]
    assert [a for a in _chrome(tmp_path) if a.startswith("--proxy-server=")]


def test_webrtc_hardening_survives_the_exemption(loopback_run, tmp_path):
    argv = _chrome(tmp_path)
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in argv


def test_loopback_drops_allowed_url_pattern(loopback_run, tmp_path):
    # Chrome 149+ ENFORCES --allowedUrlPattern, but allowed_url_patterns only ever
    # emits https://<host>/* forms from the scope patterns ("localhost"). The eval
    # target is http://127.0.0.1:PORT, so every pattern mismatches on scheme (http
    # vs https), host (127.0.0.1 vs localhost) AND port — Chrome then blocks EVERY
    # navigation and the SPA never loads (measured live: about:blank, body len 47,
    # so the DOM-XSS oracle saw an empty page and confirmed 0). A loopback nav never
    # leaves the host, so the browser-level allowlist adds nothing over the post-nav
    # scope audit that already gates it (same stance as Chrome <149, where the flag
    # is inert). Mirror the proxy exemption directly above it.
    assert not [a for a in _mcp(tmp_path) if a.startswith("--allowedUrlPattern=")]


def test_real_target_keeps_allowed_url_pattern(real_run, tmp_path):
    # The exemption is loopback-only: a real target still gets the browser-level
    # scope allowlist (defense in depth alongside the post-nav audit).
    argv = B.launch_argv("t.com", Path(tmp_path), ["t.com"], headless=True)
    assert [a for a in argv if a.startswith("--allowedUrlPattern=")]
