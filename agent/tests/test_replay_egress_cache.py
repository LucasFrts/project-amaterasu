"""The egress leak check runs once per build_send_fn call, and the replay MCP tool
rebuilds a send_fn per request — so a hunt that fires 187 replays also fires 187
public-IP probes, adding a round-trip to every single attack request. Verify the
check is memoized with a TTL instead."""
from amaterasu.agent import replay


class _Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


def _count_default_probe(monkeypatch, counter, ips=("203.0.113.9", "198.51.100.1")):
    """Count calls to the DEFAULT public-IP probe — the production path, and the only
    one that is memoized (an injected ip_fn is a seam and is always honored)."""
    def _factory(_proxy_url, _timeout):
        def fn():
            counter.append(1)
            return ips
        return fn
    monkeypatch.setattr(replay, "_default_ip_fn", _factory)


def _send(*_a, **_k):
    return {"status": 200, "headers": {}, "body": ""}


def test_egress_check_is_memoized_across_builds(monkeypatch):
    replay.clear_egress_cache()
    calls = []
    _count_default_probe(monkeypatch, calls)
    clock = _Clock()
    for _ in range(5):
        replay.build_send_fn(proxy_url="http://p:1", http_fn=_send, clock=clock)
    assert len(calls) == 1, "the public-IP probe must run once, not once per build"


def test_cache_expires_after_ttl(monkeypatch):
    replay.clear_egress_cache()
    calls = []
    _count_default_probe(monkeypatch, calls)
    clock = _Clock()
    replay.build_send_fn(proxy_url="http://p:1", http_fn=_send, clock=clock)
    clock.t += replay.EGRESS_CHECK_TTL_S + 1
    replay.build_send_fn(proxy_url="http://p:1", http_fn=_send, clock=clock)
    assert len(calls) == 2


def test_cache_is_keyed_by_proxy_url(monkeypatch):
    replay.clear_egress_cache()
    calls = []
    _count_default_probe(monkeypatch, calls)
    clock = _Clock()
    replay.build_send_fn(proxy_url="http://a:1", http_fn=_send, clock=clock)
    replay.build_send_fn(proxy_url="http://b:2", http_fn=_send, clock=clock)
    assert len(calls) == 2, "a different exit must be verified on its own"


def test_a_leaking_exit_is_not_cached_as_good_and_still_refuses(monkeypatch):
    """Fail-closed must survive memoization: a leak stays refused."""
    replay.clear_egress_cache()
    calls = []
    _count_default_probe(monkeypatch, calls, ips=("198.51.100.1", "198.51.100.1"))
    clock = _Clock()
    for _ in range(2):
        send = replay.build_send_fn(proxy_url="http://p:1", http_fn=_send, clock=clock)
        assert send("GET", "https://x/", {}, None)["refused"] == "egress-leak"
    assert len(calls) == 1, "the leak verdict is cached too — still refusing"


def test_an_injected_ip_fn_is_never_served_from_the_cache(monkeypatch):
    """An explicit seam must always be honored, or one caller's verdict answers for
    another's (this is what broke agent/tests/test_send_fn.py)."""
    replay.clear_egress_cache()
    clock = _Clock()
    leak = replay.build_send_fn(proxy_url="http://p:1", http_fn=_send, clock=clock,
                                ip_fn=lambda: ("1.2.3.4", "1.2.3.4"))
    assert leak("GET", "https://x/", {}, None)["refused"] == "egress-leak"
    clean = replay.build_send_fn(proxy_url="http://p:1", http_fn=_send, clock=clock,
                                 ip_fn=lambda: ("9.9.9.9", "1.2.3.4"))
    assert clean("GET", "https://x/", {}, None)["status"] == 200


def test_verify_egress_false_never_probes(monkeypatch):
    replay.clear_egress_cache()
    calls = []
    _count_default_probe(monkeypatch, calls)
    replay.build_send_fn(proxy_url="http://p:1", http_fn=_send, verify_egress=False)
    assert calls == []
