"""chrome-devtools-mcp must egress through the proxy on every REAL target (host has
no VPN — IP-leak guard, see test_chrome_mcp_egress.py). The ONE exception is a
loopback --target-base with egress off (the eval harness): the egress proxy routes
to a VPN exit node whose own localhost is NOT the host's target, so a proxied chrome
nav to localhost:PORT hangs/500s (the 2026-07-16 deterministic eval hang). Loopback
traffic never leaves the host, so chrome goes direct there — while the static
registry (and thus every real target) keeps the proxy untouched.
"""
import json
from pathlib import Path

from amaterasu.agent.targeturl import (chrome_should_egress_proxy,
                                       materialize_chrome_bundle,
                                       strip_chrome_proxy_args)


def test_chrome_keeps_proxy_for_real_target(monkeypatch):
    monkeypatch.delenv("AMATERASU_EGRESS", raising=False)
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "https://real.example.com")
    assert chrome_should_egress_proxy() is True


def test_chrome_keeps_proxy_for_real_target_even_egress_off(monkeypatch):
    # egress off on a REAL target is the --i-know-this-leaks debug path; the IP-leak
    # guard still applies (only loopback is exempt), so chrome keeps the proxy.
    monkeypatch.setenv("AMATERASU_EGRESS", "off")
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "https://real.example.com")
    assert chrome_should_egress_proxy() is True


def test_chrome_bypasses_proxy_for_loopback_egress_off(monkeypatch):
    monkeypatch.setenv("AMATERASU_EGRESS", "off")
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    assert chrome_should_egress_proxy() is False


def test_strip_chrome_proxy_drops_only_proxyserver():
    args = ["chrome-devtools-mcp@1.5.0", "--headless",
            "--proxyServer=http://127.0.0.1:8888",
            "--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
    out = strip_chrome_proxy_args(args)
    assert not any(a.startswith("--proxyServer=") for a in out)
    assert "--headless" in out
    assert any("force-webrtc" in a for a in out)   # WebRTC hardening untouched


def test_materialize_bundle_loopback_strips_proxy(tmp_path, monkeypatch):
    monkeypatch.setenv("AMATERASU_EGRESS", "off")
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    src = tmp_path / "reg.json"
    src.write_text(json.dumps({"mcpServers": {"chrome": {"command": "npx",
                   "args": ["x", "--proxyServer=http://127.0.0.1:8888", "--headless"]}}}))
    out = materialize_chrome_bundle(src, tmp_path)
    assert Path(out) != Path(src)                   # a distinct de-proxied copy
    cfg = json.loads(Path(out).read_text())
    chrome_args = cfg["mcpServers"]["chrome"]["args"]
    assert not any(a.startswith("--proxyServer=") for a in chrome_args)
    assert "--headless" in chrome_args


def test_materialize_bundle_real_target_returns_original(tmp_path, monkeypatch):
    monkeypatch.delenv("AMATERASU_EGRESS", raising=False)
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "https://real.example.com")
    src = tmp_path / "reg.json"
    src.write_text(json.dumps({"mcpServers": {"chrome":
                   {"args": ["--proxyServer=http://127.0.0.1:8888"]}}}))
    out = materialize_chrome_bundle(src, tmp_path)
    assert Path(out) == Path(src)                   # unchanged — proxy stays (guard)
