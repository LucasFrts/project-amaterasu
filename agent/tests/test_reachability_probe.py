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


def test_egress_refusal_exposes_the_refusal_reason_distinct_from_status():
    """Finding 1: a refusal is evidence about OUR transport, not the host — the
    caller must be able to tell a refusal apart from a genuine transport failure
    via the dedicated `refused` key, not by string-matching `status`."""
    send = lambda m, u, h, b: {"status": 0, "headers": {}, "body": "",
                               "refused": "egress-leak"}
    out = hb.probe_reachable("https://h.test", send_fn=send, retries=0)
    assert out["reachable"] is False
    assert out["refused"] == "egress-leak"


def test_genuine_transport_failure_has_no_refused_reason():
    def send(m, u, h, b):
        raise TimeoutError("connect timeout")
    out = hb.probe_reachable("https://h.test", send_fn=send, retries=0)
    assert out["reachable"] is False
    assert not out.get("refused")


def test_reachable_probe_has_no_refused_reason():
    send = lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}
    out = hb.probe_reachable("https://h.test", send_fn=send)
    assert out["reachable"] is True
    assert not out.get("refused")


def test_status_zero_is_unreachable():
    send = lambda m, u, h, b: {"status": 0, "headers": {}, "body": ""}
    assert hb.probe_reachable("https://h.test", send_fn=send, retries=0)["reachable"] is False


def test_unreachable_streak_demotes_instead_of_abandoning():
    """Unit-level arithmetic check on hb.reclaim's demotion math only — it does
    NOT exercise the orchestrator's Step 5b wiring (the `_left`/`_demote`
    computation and the `if unreachable and unreachable % UNREACHABLE_SURFACE_CAP
    == 0:` call site in orchestrator.py), so it would still pass even if that
    wiring were deleted entirely. That gap is closed by
    test_streak_demotion_reduces_host_spend_without_abandoning below, which
    drives the real orchestrator.run() and asserts on its actual behavior."""
    from amaterasu.agent import host_budget as hb
    alloc = {"noisy": 20, "next": 10}
    left, spent = 20, 4
    demote = (left - spent) // 2
    out = hb.reclaim(alloc, "noisy", demote, remaining=["next"],
                     value_fn=lambda h: 1.0)
    assert out["noisy"] == 20 - demote
    assert out["next"] == 10 + demote
    assert sum(out.values()) == sum(alloc.values())


def test_streak_demotion_reduces_host_spend_without_abandoning(tmp_path, monkeypatch):
    """Orchestrator wiring for Step 5b: a reachable host whose hunts keep missing
    the surface (every hunt reply is an empty candidate list, so
    _verdict_reasoning's surface_reached stays False every time) trips the
    UNREACHABLE_SURFACE_CAP streak and is DEMOTED — it must spend fewer hunts
    than its original quota, but must never be abandoned (no host_abandoned
    event; the probe itself reports this host as reachable throughout)."""
    from amaterasu.agent import host_budget as hb
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.provider import FakeProvider

    monkeypatch.setattr(O, "HUNT_WAVE_WIDTH", 1)
    monkeypatch.setattr(hb, "allocate", lambda hosts, total, **k: {"a.t.com": 20})

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()

    def reachable_send(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": ""}

    # 20 distinct leads (own URL each) so the host never runs out of worklist
    # before its quota — every hunt reply is an empty candidate list, so no
    # probe/candidate is ever recorded and surface_reached is False every time.
    seed = [{"url": f"https://a.t.com/p{i}", "host": "a.t.com", "param": "q",
             "vuln_class": "idor", "impact_tier": 1} for i in range(20)]
    provider = FakeProvider(['```json\n[]\n```'] * 20)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=20,
          always_on=False, payload_forge=False,
          reachability_send_fn=reachable_send)

    hunt_prompts = [c for c in provider.calls if "# THIS LEAD:" in c]
    events = (tmp_path / "t.com" / "events.jsonl").read_text()
    assert 0 < len(hunt_prompts) < 20, (
        f"expected the streak demotion to cut the host's spend below its quota "
        f"of 20, got {len(hunt_prompts)} hunts")
    assert '"host_abandoned"' not in events, \
        "a reachable host must be demoted, never abandoned, on a streak alone"
    assert '"unreachable_streak"' in events, \
        "the streak never tripped — the test fixture proves nothing"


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


def test_egress_refused_host_is_hunted_not_abandoned(tmp_path):
    """Finding 1: a probe refused by the egress fail-closed guard (e.g. a bad
    exit-IP check, CACHED for EGRESS_CHECK_TTL_S per replay.py) must NOT be
    mistaken for a dead host. The host must still be hunted, its quota must not
    be reclaimed, and a distinct `probe_inconclusive` event (not
    `host_abandoned`) must record why."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.provider import FakeProvider

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()

    def refused_send(method, url, headers, body):
        return {"status": 0, "headers": {}, "body": "", "refused": "egress-leak"}

    provider = FakeProvider(['```json\n[]\n```'])
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=[{"url": "https://a.t.com/x", "host": "a.t.com",
                         "param": "q", "vuln_class": "xss", "impact_tier": 1}],
          phases=["recon", "hunt"], max_hunts=20, always_on=False,
          reachability_send_fn=refused_send)

    events = (tmp_path / "t.com" / "events.jsonl").read_text()
    assert '"probe_inconclusive"' in events, \
        "an egress refusal must be surfaced distinctly, not silently swallowed"
    assert '"host_abandoned"' not in events, \
        "an egress refusal is evidence about OUR transport, not the host — it must not abandon it"
    assert [c for c in provider.calls if "# THIS LEAD:" in c], \
        "the host must still be hunted despite the refused probe"


def test_probe_threads_reachability_probe_timeout_not_replay_default(monkeypatch, tmp_path):
    """Finding 3: REACHABILITY_PROBE_TIMEOUT must reach build_send_fn's `timeout`
    kwarg at the probe's construction site — otherwise the probe silently
    inherits REPLAY_HTTP_TIMEOUT (20s) and the config value is dead. This test
    does NOT pass reachability_send_fn, so the orchestrator must build its own
    send_fn via replay_mod.build_send_fn — captured here instead of hitting the
    real network."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent import replay as replay_mod
    from amaterasu.agent.config import REACHABILITY_PROBE_TIMEOUT
    from amaterasu.agent.provider import FakeProvider

    captured = {}
    real_build_send_fn = replay_mod.build_send_fn
    def spy_build_send_fn(*a, **k):
        captured.update(k)
        return lambda method, url, headers, body: {"status": 200, "headers": {}, "body": ""}
    monkeypatch.setattr(replay_mod, "build_send_fn", spy_build_send_fn)

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider(['```json\n[]\n```']), runner_fn=runner_fn,
          query_fn=lambda t: [],
          seed_surface=[{"url": "https://a.t.com/x", "host": "a.t.com",
                         "param": "q", "vuln_class": "xss", "impact_tier": 1}],
          phases=["recon", "hunt"], max_hunts=20, always_on=False)

    assert captured.get("timeout") == REACHABILITY_PROBE_TIMEOUT, (
        f"expected build_send_fn(timeout={REACHABILITY_PROBE_TIMEOUT}), got {captured}")


def test_zero_quota_host_is_never_probed(monkeypatch, tmp_path):
    """Finding 2: a host with 0 allocated quota (the degrade branch of `allocate`
    on a wide-scope program) has nothing to protect — probing it wastes up to
    (retries+1) * REACHABILITY_PROBE_TIMEOUT seconds for no benefit. The probe's
    send_fn must never be called for that host."""
    from amaterasu.agent import host_budget as hb
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.provider import FakeProvider

    monkeypatch.setattr(hb, "allocate",
                        lambda hosts, total, **k: {"a.t.com": 1, "zero.t.com": 0})

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\nzero.t.com\n" if tool == "subfinder" else ""
        return _R()

    probed_hosts = []
    def recording_send(method, url, headers, body):
        probed_hosts.append(url)
        return {"status": 200, "headers": {}, "body": ""}

    seed = [{"url": "https://a.t.com/x", "host": "a.t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1},
            {"url": "https://zero.t.com/x", "host": "zero.t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1}]

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider(['```json\n[]\n```']), runner_fn=runner_fn,
          query_fn=lambda t: [], seed_surface=seed, phases=["recon", "hunt"],
          max_hunts=20, always_on=False, reachability_send_fn=recording_send)

    assert not any("zero.t.com" in u for u in probed_hosts), \
        f"zero-quota host was probed anyway: {probed_hosts}"
    assert any("a.t.com" in u for u in probed_hosts), \
        "the funded host was never probed — the fixture proves nothing"
