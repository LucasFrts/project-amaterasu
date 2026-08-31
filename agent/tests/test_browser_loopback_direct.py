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
