"""FIX A: wait for the login Chrome's CDP port before prefill; prefill is non-fatal."""
from urllib.error import URLError

import pytest

from amaterasu.agent import browser as B


def _fake_urlopen(outcomes):
    """Scripted urlopen: each call pops the next outcome (Exception -> raised)."""
    calls = []
    it = iter(outcomes)

    def fake(url, timeout=None):
        calls.append(url)
        out = next(it)
        if isinstance(out, BaseException):
            raise out
        return out
    fake.calls = calls
    return fake


def test_wait_for_cdp_ready_true_on_first_success():
    fake = _fake_urlopen([object()])
    assert B._wait_for_cdp_ready(9333, tries=3, interval=0, urlopen_fn=fake) is True
    assert len(fake.calls) == 1
    assert fake.calls[0] == "http://127.0.0.1:9333/json/version"


def test_wait_for_cdp_ready_retries_then_succeeds():
    fake = _fake_urlopen([URLError("refused"), URLError("refused"), object()])
    assert B._wait_for_cdp_ready(9333, tries=5, interval=0, urlopen_fn=fake) is True
    assert len(fake.calls) == 3


def test_wait_for_cdp_ready_false_after_exhausting_tries():
    fake = _fake_urlopen([URLError("refused")] * 3)
    assert B._wait_for_cdp_ready(9333, tries=3, interval=0, urlopen_fn=fake) is False
    assert len(fake.calls) == 3


def test_main_up_skips_prefill_when_cdp_never_ready(monkeypatch, capsys):
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn", lambda apex, apex_dir, pats: "203.0.113.9")
    monkeypatch.setattr(B, "_SPAWN_FN", lambda argv: None)
    monkeypatch.setattr(B, "_wait_for_cdp_ready", lambda port, **kw: False)

    def no_prefill(*a, **kw):
        raise AssertionError("_prefill_login should not be called")
    monkeypatch.setattr(B, "_prefill_login", no_prefill)

    assert B.main(["up", "t.com", "--port", "9333"]) == 0
    assert "skipping prefill" in capsys.readouterr().out


def test_main_up_swallows_prefill_exception(monkeypatch, capsys):
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn", lambda apex, apex_dir, pats: "203.0.113.9")
    monkeypatch.setattr(B, "_SPAWN_FN", lambda argv: None)
    monkeypatch.setattr(B, "_wait_for_cdp_ready", lambda port, **kw: True)

    def boom(*a, **kw):
        raise RuntimeError("boom")
    monkeypatch.setattr(B, "_prefill_login", boom)

    assert B.main(["up", "t.com", "--port", "9333"]) == 0  # no traceback escapes
    out = capsys.readouterr().out
    assert "pre-fill failed" in out and "boom" in out
