import pytest

from amaterasu.agent import host_budget as hb


def test_any_http_status_counts_as_reachable():
    for status in (200, 301, 404, 500):
        send = lambda m, u, h, b: {"status": status, "headers": {}, "body": ""}
        assert hb.probe_reachable("https://h.test", send_fn=send)["reachable"] is True


@pytest.mark.parametrize("status", [401, 403])
def test_auth_wall_is_reachable_not_dead(status):
    """A login wall proves the host answers — it must never be abandoned for it."""
    send = lambda m, u, h, b: {"status": status, "headers": {}, "body": ""}
    out = hb.probe_reachable("https://h.test", send_fn=send)
    assert out["reachable"] is True and out["status"] == status


def test_transport_failure_retries_then_reports_unreachable():
    attempts = []
    def send(m, u, h, b):
        attempts.append(u)
        raise TimeoutError("connect timeout")
    out = hb.probe_reachable("https://h.test", send_fn=send, retries=1)
    assert out["reachable"] is False
    assert len(attempts) == 2          # first try + one retry


def test_recovers_on_the_retry():
    calls = {"n": 0}
    def send(m, u, h, b):
        calls["n"] += 1
        if calls["n"] == 1:
            raise TimeoutError("hiccup")
        return {"status": 200, "headers": {}, "body": ""}
    assert hb.probe_reachable("https://h.test", send_fn=send, retries=1)["reachable"] is True


def test_egress_refusal_is_unreachable():
    send = lambda m, u, h, b: {"status": 0, "headers": {}, "body": "",
                               "refused": "egress-leak"}
    out = hb.probe_reachable("https://h.test", send_fn=send, retries=0)
    assert out["reachable"] is False
    assert out["status"] == "egress-leak"


def test_status_zero_is_unreachable():
    send = lambda m, u, h, b: {"status": 0, "headers": {}, "body": ""}
    assert hb.probe_reachable("https://h.test", send_fn=send, retries=0)["reachable"] is False


def test_unreachable_streak_demotes_instead_of_abandoning():
    """A reachable host whose hunts keep missing the surface loses half its
    remaining quota to the hosts still ahead — it is demoted, never cut, because
    the streak signal alone cannot prove the host is dead."""
    from amaterasu.agent import host_budget as hb
    alloc = {"noisy": 20, "next": 10}
    left, spent = 20, 4
    demote = (left - spent) // 2
    out = hb.reclaim(alloc, "noisy", demote, remaining=["next"],
                     value_fn=lambda h: 1.0)
    assert out["noisy"] == 20 - demote
    assert out["next"] == 10 + demote
    assert sum(out.values()) == sum(alloc.values())


def test_unreachable_host_is_abandoned_before_spending_budget(tmp_path):
    """The privy failure in one test: a host that does not answer must cost zero
    hunts, not ninety minutes."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.provider import FakeProvider

    def runner_fn(tool, target):
        class _R:
            stdout = "dead.t.com\n" if tool == "subfinder" else ""
        return _R()

    def dead_send(method, url, headers, body):
        raise TimeoutError("connect timeout")

    provider = FakeProvider([])
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=[{"url": "https://dead.t.com/x", "host": "dead.t.com",
                         "param": "q", "vuln_class": "xss", "impact_tier": 1}],
          phases=["recon", "hunt"], max_hunts=20, reachability_send_fn=dead_send)

    events = (tmp_path / "t.com" / "events.jsonl").read_text()
    assert '"host_abandoned"' in events
    assert '"unreachable"' in events
    assert not [c for c in provider.calls if "dead.t.com" in c], \
        "budget was spent on an unreachable host"
