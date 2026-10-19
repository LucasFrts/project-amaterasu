import pytest

from amaterasu.agent.battery.payloads import PAYLOADS, resolve
from amaterasu.agent.battery.schema import Send


def test_resolve_inline_marker():
    send = Send(payload="'\"><x{{marker}}>")
    out = resolve(send, marker="ab12cd34")
    assert out == "'\"><xab12cd34>"
    assert "{{marker}}" not in out


def test_resolve_rand_marker_alias():
    send = Send(payload="<x{{rand_marker}}>")
    out = resolve(send, marker="ab12cd34")
    assert out == "<xab12cd34>"


def test_resolve_by_ref():
    # the example template's ref must resolve
    send = Send(payload_ref="xss/reflect-unique-marker")
    out = resolve(send, marker="ab12cd34")
    assert "ab12cd34" in out
    assert "xss/reflect-unique-marker" in PAYLOADS


def test_unknown_ref_raises():
    send = Send(payload_ref="nope/does-not-exist")
    with pytest.raises(KeyError):
        resolve(send, marker="ab12cd34")
