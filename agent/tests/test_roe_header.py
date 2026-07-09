"""ROE header injection (mandatory `HackerOne: <handle>` on every request).

Scope: some H1 programs (Stripchat) require an identifying header on EVERY
request. The handle comes from HACKERONE_HANDLE (repo-root .env -> os.environ).
No handle set -> no header, so non-mandating programs are unaffected.
"""
import pytest

from amaterasu.agent import roe
from amaterasu.agent import replay
from amaterasu.agent.scope_gate import ScopeGate


@pytest.fixture
def handle(monkeypatch):
    monkeypatch.setenv("HACKERONE_HANDLE", "frts-json")


@pytest.fixture
def no_handle(monkeypatch):
    monkeypatch.delenv("HACKERONE_HANDLE", raising=False)


def test_roe_headers_present_when_handle_set(handle):
    assert roe.roe_headers() == {"HackerOne": "frts-json"}


def test_roe_headers_empty_when_handle_unset(no_handle):
    assert roe.roe_headers() == {}


def test_roe_headers_empty_when_handle_blank(monkeypatch):
    monkeypatch.setenv("HACKERONE_HANDLE", "   ")
    assert roe.roe_headers() == {}


def test_roe_header_args_flat_line_when_set(handle):
    assert roe.roe_header_args() == ["HackerOne: frts-json"]


def test_roe_header_args_empty_when_unset(no_handle):
    assert roe.roe_header_args() == []


def test_build_send_fn_injects_roe_header(handle):
    seen = {}

    def http_fn(method, url, headers, body):
        seen.update(headers=headers)
        return {"status": 200, "headers": {}, "body": "ok"}

    send = replay.build_send_fn(http_fn=http_fn, verify_egress=False)
    send("GET", "https://x.test/a", {"Accept": "application/json"}, None)
    assert seen["headers"]["HackerOne"] == "frts-json"
    assert seen["headers"]["Accept"] == "application/json"   # existing headers kept


def test_build_send_fn_no_roe_header_when_unset(no_handle):
    seen = {}

    def http_fn(method, url, headers, body):
        seen.update(headers=headers)
        return {"status": 200, "headers": {}, "body": "ok"}

    send = replay.build_send_fn(http_fn=http_fn, verify_egress=False)
    send("GET", "https://x.test/a", {"Accept": "*/*"}, None)
    assert "HackerOne" not in seen["headers"]


def test_replay_end_to_end_carries_roe_header(handle):
    """A full replay() through build_send_fn stamps the ROE header on the wire."""
    seen = {}

    def http_fn(method, url, headers, body):
        seen.update(headers=headers)
        return {"status": 200, "headers": {}, "body": "ok"}

    send = replay.build_send_fn(http_fn=http_fn, verify_egress=False)
    inst = {"method": "GET", "url": "https://x.test/api/1", "headers": {}, "body": None}
    replay.replay(inst, identity=None, scope_gate=ScopeGate(["x.test"]), send_fn=send)
    assert seen["headers"]["HackerOne"] == "frts-json"
