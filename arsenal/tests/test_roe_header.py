"""ROE header injection into arsenal tool commands (mirrors _apply_auth): a tool
that declares a `header_flag` gets `<flag> "HackerOne: <handle>"` appended when
HACKERONE_HANDLE is set. No handle, or no header_flag -> command unchanged.
"""
import pytest

from amaterasu.arsenal import runner


@pytest.fixture
def handle(monkeypatch):
    monkeypatch.setenv("HACKERONE_HANDLE", "frts-json")


def test_apply_roe_header_appends_when_flag_and_handle(handle):
    cmd = ["httpx", "-u", "https://x.test"]
    tool = {"header_flag": "-H"}
    out = runner._apply_roe_header(cmd, tool)
    assert out == ["httpx", "-u", "https://x.test", "-H", "HackerOne: frts-json"]


def test_apply_roe_header_noop_without_flag(handle):
    cmd = ["nmap", "x.test"]
    tool = {}                       # no header_flag -> can't carry the header
    assert runner._apply_roe_header(cmd, tool) == ["nmap", "x.test"]


def test_apply_roe_header_noop_without_handle(monkeypatch):
    monkeypatch.delenv("HACKERONE_HANDLE", raising=False)
    cmd = ["httpx", "-u", "https://x.test"]
    tool = {"header_flag": "-H"}
    assert runner._apply_roe_header(cmd, tool) == ["httpx", "-u", "https://x.test"]
