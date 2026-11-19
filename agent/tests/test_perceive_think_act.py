import pytest
import json

from amaterasu.agent.perceive_think_act import (
    _resolve_in_scope_target,
    _tolerant_extract_json,
    _repair_and_load,
    _trim_dom,
    _dom_has_form,
    _RAW_REPLY_TAIL_CAP,
    Capture,
    Decision,
    LoopResult,
    RateTracker,
    _act,
    _analyze,
    _capture,
    _emit_step,
    default_jitter,
    run_loop,
)


class _FakeBackend:
    def __init__(self, url="https://x.test/a", dom="<html>ok</html>",
                 network=None, fail=()):
        self._url = url
        self._dom = dom
        self._network = network if network is not None else [{"url": "/api", "status": 200}]
        self._fail = set(fail)
        self.since_seen = "unset"

    def current_url(self):
        if "current_url" in self._fail:
            raise RuntimeError("boom")
        return self._url

    def snapshot_dom(self):
        if "snapshot_dom" in self._fail:
            raise RuntimeError("boom")
        return self._dom

    def observe_network(self, since=None):
        self.since_seen = since
        if "observe_network" in self._fail:
            raise RuntimeError("boom")
        return self._network


def test_capture_builds_from_backend():
    fake = _FakeBackend()
    cap = _capture(fake, step_index=0)
    assert isinstance(cap, Capture)
    assert cap.url == "https://x.test/a"
    assert cap.dom == "<html>ok</html>"
    assert cap.network_tail == [{"url": "/api", "status": 200}]
    assert cap.step_index == 0


def test_capture_degrades_on_backend_exception():
    fake = _FakeBackend(fail={"snapshot_dom"})
    cap = _capture(fake, step_index=3)
    assert isinstance(cap, Capture)
    assert cap.dom == ""
    assert cap.url == "https://x.test/a"
    assert cap.network_tail == [{"url": "/api", "status": 200}]
    assert cap.step_index == 3


def test_capture_degrades_on_network_exception():
    fake = _FakeBackend(fail={"observe_network"})
    cap = _capture(fake, step_index=1)
    assert cap.network_tail == []
    assert cap.url == "https://x.test/a"
    assert cap.dom == "<html>ok</html>"


def test_capture_degrades_on_url_exception():
    fake = _FakeBackend(fail={"current_url"})
    cap = _capture(fake, step_index=2)
    assert cap.url == ""
    assert cap.dom == "<html>ok</html>"
    assert cap.network_tail == [{"url": "/api", "status": 200}]


def test_capture_passes_since_to_observe_network():
    fake = _FakeBackend()
    _capture(fake, step_index=0, since=42)
    assert fake.since_seen == 42


class _FakeProvider:
    def __init__(self, reply=None, exc=None):
        self._reply = reply
        self._exc = exc
        self.last_prompt = None

    def complete(self, prompt, *, model, max_turns, timeout, tools_on):
        self.last_prompt = prompt
        if self._exc is not None:
            raise self._exc
        return self._reply


def _capture_fixture():
    return Capture(url="https://x.test/a", dom="<html>ok</html>",
                    network_tail=[], step_index=0)


def test_analyze_parses_valid_decision():
    reply = (
        '```json\n'
        '{"action": "click", "target": "uid-5", "value": null, '
        '"rationale": "button looks promising", "confidence": 0.8, '
        '"new_knowledge": ["found a login form"]}\n'
        '```'
    )
    provider = _FakeProvider(reply=reply)
    decision = _analyze(_capture_fixture(), goal="find IDOR", history=[],
                        provider=provider, model="ds-flash")
    assert isinstance(decision, Decision)
    assert decision.action == "click"
    assert decision.target == "uid-5"
    assert decision.value is None
    assert decision.rationale == "button looks promising"
    assert decision.confidence == 0.8
    assert decision.new_knowledge == ["found a login form"]


def test_analyze_unparseable_reply_is_a_clean_stop():
    provider = _FakeProvider(reply="not json at all, just prose")
    decision = _analyze(_capture_fixture(), goal="find IDOR", history=[],
                        provider=provider, model="ds-flash")
    assert decision.action == "stop"
    assert decision.rationale


def test_analyze_provider_exception_is_a_clean_stop():
    provider = _FakeProvider(exc=RuntimeError("boom"))
    decision = _analyze(_capture_fixture(), goal="find IDOR", history=[],
                        provider=provider, model="ds-flash")
    assert decision.action == "stop"
    assert decision.rationale


def test_analyze_rejects_decision_missing_required_fields():
    reply = '```json\n{"rationale": "no action field", "confidence": 0.5}\n```'
    provider = _FakeProvider(reply=reply)
    decision = _analyze(_capture_fixture(), goal="find IDOR", history=[],
                        provider=provider, model="ds-flash")
    assert decision.action == "stop"
    assert decision.rationale


def test_analyze_prompt_mentions_non_linear_navigation():
    provider = _FakeProvider(reply='```json\n{"action": "stop", "rationale": "x", "confidence": 0.1}\n```')
    _analyze(_capture_fixture(), goal="find IDOR", history=[], provider=provider,
             model="ds-flash")
    assert "adjacent" in provider.last_prompt or "non-linear" in provider.last_prompt.lower()


def test_analyze_bounds_history_tail_in_prompt():
    provider = _FakeProvider(reply='```json\n{"action": "stop", "rationale": "x", "confidence": 0.1}\n```')
    history = [{"step": i} for i in range(20)]
    _analyze(_capture_fixture(), goal="find IDOR", history=history, provider=provider,
             model="ds-flash")
    assert "'step': 0}" not in provider.last_prompt
    assert "'step': 19}" in provider.last_prompt


class _FakeGate:
    def __init__(self, allowed=True):
        self._allowed = allowed
        self.calls = []

    def allows(self, host_or_url):
        self.calls.append(host_or_url)
        return self._allowed


class _ActBackend:
    def __init__(self, fail=(), call_log=None):
        self._fail = set(fail)
        self.calls = []
        self.call_log = call_log if call_log is not None else []

    def navigate(self, url):
        self.calls.append(("navigate", url))
        self.call_log.append("navigate")
        if "navigate" in self._fail:
            raise RuntimeError("backend boom")

    def click(self, uid):
        self.calls.append(("click", uid))
        self.call_log.append("click")
        if "click" in self._fail:
            raise RuntimeError("backend boom")

    def fill(self, uid, value):
        self.calls.append(("fill", uid, value))
        self.call_log.append("fill")
        if "fill" in self._fail:
            raise RuntimeError("backend boom")


def _nav_decision(target="https://x.test/a"):
    return Decision(action="navigate", target=target, value=None,
                    rationale="go", confidence=0.9, new_knowledge=[])


def test_act_blocks_out_of_scope_navigate():
    gate = _FakeGate(allowed=False)
    backend = _ActBackend()
    result = _act(_nav_decision(), backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] == "out-of-scope"
    assert backend.calls == []


def test_act_blocks_out_of_scope_submit():
    gate = _FakeGate(allowed=False)
    backend = _ActBackend()
    decision = Decision(action="submit", target="https://x.test/form-submit",
                        value=None, rationale="submit it", confidence=0.6,
                        new_knowledge=[])
    result = _act(decision, backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] == "out-of-scope"
    assert backend.calls == []


def test_act_scope_gate_exception_fails_closed():
    class _RaisingGate:
        def allows(self, host_or_url):
            raise RuntimeError("gate boom")

    backend = _ActBackend()
    result = _act(_nav_decision(), backend, scope_gate=_RaisingGate(),
                   jitter_fn=lambda: 0, rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] == "out-of-scope"
    assert backend.calls == []


def test_act_executes_in_scope_navigate_and_sleeps():
    gate = _FakeGate(allowed=True)
    call_log = []
    backend = _ActBackend(call_log=call_log)

    def jitter_fn():
        call_log.append("jitter")
        return 0

    result = _act(_nav_decision("https://x.test/b"), backend, scope_gate=gate,
                   jitter_fn=jitter_fn, rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is True
    assert ("navigate", "https://x.test/b") in backend.calls
    assert call_log.index("jitter") < call_log.index("navigate")


def test_act_type_action_calls_fill():
    gate = _FakeGate(allowed=True)
    backend = _ActBackend()
    decision = Decision(action="type", target="uid1", value="hello",
                        rationale="fill it", confidence=0.7, new_knowledge=[])
    result = _act(decision, backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is True
    assert ("fill", "uid1", "hello") in backend.calls


def test_act_backend_exception_is_a_failed_step_not_a_raise():
    gate = _FakeGate(allowed=True)
    backend = _ActBackend(fail={"navigate"})
    result = _act(_nav_decision(), backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] is not None
    assert "backend boom" in result["blocked_reason"]


def test_act_wait_and_stop_are_noops_not_refusals():
    gate = _FakeGate(allowed=True)
    backend = _ActBackend()
    for action in ("wait", "stop"):
        decision = Decision(action=action, target=None, value=None,
                            rationale="pause", confidence=0.5, new_knowledge=[])
        result = _act(decision, backend, scope_gate=gate, jitter_fn=lambda: 0,
                       rate_tracker=RateTracker(), wander_state={})
        assert result["acted"] is False
        assert result["blocked_reason"] is None
    assert backend.calls == []


def test_rate_tracker_blocks_4th_hit_in_window():
    tracker = RateTracker(k=3, window_s=300)
    key = ("navigate", "/a")
    for _ in range(3):
        tracker.record(key)
    assert tracker.allow(key) is False
    other_key = ("navigate", "/b")
    assert tracker.allow(other_key) is True


def test_rate_tracker_prunes_expired_hits():
    now = [0.0]
    tracker = RateTracker(k=3, window_s=300, now_fn=lambda: now[0])
    key = ("navigate", "/a")
    for _ in range(3):
        tracker.record(key)
    assert tracker.allow(key) is False
    now[0] = 301.0
    assert tracker.allow(key) is True


def test_act_refuses_action_whose_endpoint_is_rate_limited():
    gate = _FakeGate(allowed=True)
    backend = _ActBackend()
    tracker = RateTracker(k=3, window_s=300)
    target = "https://x.test/limited"
    key = ("navigate", target)
    for _ in range(3):
        tracker.record(key)
    result = _act(_nav_decision(target), backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=tracker, wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] is not None
    assert "rate" in result["blocked_reason"].lower()
    assert backend.calls == []


def test_default_jitter_returns_float_in_expected_ranges():
    import random

    random.seed(1)
    samples = [default_jitter() for _ in range(200)]
    assert all(isinstance(s, float) for s in samples)
    assert all(2 <= s <= 45 for s in samples)
    assert any(s > 6 for s in samples)
    assert any(s <= 6 for s in samples)


# ---------------------------------------------------------------------------
# run_loop() — tying capture/analyze/act together + stopping conditions.
# ---------------------------------------------------------------------------


def _reply_for(action, new_knowledge=None, target=None):
    return json.dumps({
        "action": action,
        "target": target,
        "value": None,
        "rationale": "r",
        "confidence": 0.5,
        "new_knowledge": new_knowledge or [],
    })


class _LoopBackend:
    """A fake backend good enough for run_loop: tracks call order, never
    fails, no-ops set_cookies/close unless spies are supplied."""

    def __init__(self, url="https://x.test/a", on_close=None, on_set_cookies=None):
        self._url = url
        self.call_order = []
        self._on_close = on_close
        self._on_set_cookies = on_set_cookies

    def current_url(self):
        return self._url

    def snapshot_dom(self):
        self.call_order.append(("snapshot_dom",))
        return "<html>ok</html>"

    def observe_network(self, since=None):
        return []

    def navigate(self, url):
        self.call_order.append(("navigate", url))

    def click(self, uid):
        self.call_order.append(("click", uid))

    def fill(self, uid, value):
        self.call_order.append(("fill", uid, value))

    def set_cookies(self, cookies, domain):
        self.call_order.append(("set_cookies", cookies, domain))
        if self._on_set_cookies:
            self._on_set_cookies(cookies, domain)
        return len(cookies)

    def close(self):
        self.call_order.append(("close",))
        if self._on_close:
            self._on_close()


class _SequenceProvider:
    """Returns one canned reply per call to complete(), in order; repeats the
    last reply once exhausted."""

    def __init__(self, replies):
        self._replies = list(replies)
        self.calls = 0

    def complete(self, prompt, *, model, max_turns, timeout, tools_on):
        reply = self._replies[min(self.calls, len(self._replies) - 1)]
        self.calls += 1
        return reply


def _gate_allow_all():
    return _FakeGate(allowed=True)


def test_run_loop_stops_at_max_iterations():
    provider = _SequenceProvider([_reply_for("click", new_knowledge=["fact"], target="uid")])
    result = run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=5,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
    )
    assert isinstance(result, LoopResult)
    assert len(result.steps) == 5
    assert result.status == "stopped"


def test_run_loop_stops_on_model_stop_decision():
    provider = _SequenceProvider([
        _reply_for("click", new_knowledge=["fact"], target="uid"),
        _reply_for("stop"),
    ])
    result = run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=25,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
    )
    assert len(result.steps) == 2
    assert result.status == "completed"


def test_run_loop_offers_write_rows_to_on_request_hook():
    # The capture hook (B1): run_loop offers each observed WRITE request to
    # on_request(backend, row), skipping reads.
    class _NetBackend(_LoopBackend):
        def observe_network(self, since=None):
            return [{"reqid": 1, "method": "POST", "url": "https://x.test/api/Users",
                     "status": 200},
                    {"reqid": 2, "method": "GET", "url": "https://x.test/", "status": 200}]

    seen = []
    provider = _SequenceProvider([_reply_for("stop")])
    run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _NetBackend(), max_iterations=3,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        on_request=lambda backend, row: seen.append(row),
        # Not testing anti-premature-stop here -- this test is about the
        # on_request capture hook, so opt the immediate "stop" out of the
        # new nudge-and-reject logic (min_acted_before_stop=0 means ANY
        # acted_count, including 0, satisfies the honor-the-stop check).
        min_acted_before_stop=0,
    )
    assert [r["method"] for r in seen] == ["POST"]   # GET never offered
    assert seen[0]["reqid"] == 1


def test_run_loop_on_request_failure_never_breaks_the_loop():
    class _NetBackend(_LoopBackend):
        def observe_network(self, since=None):
            return [{"reqid": 1, "method": "POST", "url": "https://x.test/a", "status": 200}]

    def boom(backend, row):
        raise RuntimeError("capture blew up")

    provider = _SequenceProvider([_reply_for("stop")])
    result = run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _NetBackend(), max_iterations=3,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        on_request=boom,
        # Not testing anti-premature-stop here -- see sibling test above.
        min_acted_before_stop=0,
    )
    assert result.status == "completed"   # the loop survived the hook raising


def test_run_loop_stops_on_no_progress_streak():
    provider = _SequenceProvider([_reply_for("click", new_knowledge=[], target="uid")])
    result = run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=25,
        no_progress_limit=4, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
    )
    assert len(result.steps) == 4
    assert result.status == "stopped"
    assert "no new knowledge" in result.why


def test_run_loop_applies_auth_ctx_cookies_before_first_navigate():
    backend = _LoopBackend()
    provider = _SequenceProvider([_reply_for("navigate", target="https://x.test/b")])
    run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=1,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        auth_ctx={"cookies": {"session": "abc"}, "domain": "x.test"},
    )
    kinds = [c[0] for c in backend.call_order]
    assert "set_cookies" in kinds
    assert kinds.index("set_cookies") < kinds.index("navigate")


def test_run_loop_backend_open_failure_returns_error_status():
    def _boom():
        raise RuntimeError("no browser")

    provider = _SequenceProvider([_reply_for("stop")])
    result = run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=_boom, max_iterations=5,
    )
    assert result.status == "error"
    assert result.steps == []


def test_run_loop_always_closes_backend():
    closed = []
    backend = _LoopBackend(on_close=lambda: closed.append(True))
    provider = _SequenceProvider([
        _reply_for("click", new_knowledge=["a"], target="uid"),
        _reply_for("stop"),
    ])
    run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=25,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
    )
    assert closed == [True]


def test_run_loop_knowledge_is_the_union_of_all_steps():
    provider = _SequenceProvider([
        _reply_for("click", new_knowledge=["fact-1"], target="uid"),
        _reply_for("click", new_knowledge=["fact-1", "fact-2"], target="uid"),
        _reply_for("stop"),
    ])
    result = run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=25,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
    )
    assert set(result.knowledge) == {"fact-1", "fact-2"}
    assert len(result.knowledge) == 2


def test_run_loop_navigates_to_host_before_first_capture():
    backend = _LoopBackend()
    provider = _SequenceProvider([_reply_for("stop")])
    run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=5,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
    )
    kinds = [c[0] for c in backend.call_order]
    assert ("navigate", "https://x.test") in backend.call_order
    assert kinds.index("navigate") < kinds.index("snapshot_dom")


def test_run_loop_navigate_failure_does_not_abort_run():
    class _BoomNavBackend(_LoopBackend):
        def navigate(self, url):
            self.call_order.append(("navigate", url))
            raise RuntimeError("navigate boom")

    backend = _BoomNavBackend()
    provider = _SequenceProvider([_reply_for("stop")])
    result = run_loop(
        "x.test", "find bugs", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=5,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        # Not testing anti-premature-stop here -- this test is about the
        # best-effort initial navigate(), not the stop decision.
        min_acted_before_stop=0,
    )
    assert ("navigate", "https://x.test") in backend.call_order
    assert result.status == "completed"
    assert ("snapshot_dom",) in backend.call_order


# --- IIV P0 Task 1: scope-guided navigation + progress accounting ----------


class _NavBackend(_LoopBackend):
    """current_url tracks the last navigate(), like a real browser."""

    def __init__(self):
        super().__init__(url="https://x.test/start")

    def navigate(self, url):
        super().navigate(url)
        self._url = url


class _HostGate:
    """Allows only x.test URLs."""

    def allows(self, host_or_url):
        return "x.test" in str(host_or_url)


def _nav_reply(url, kn=None):
    return _reply_for("navigate", new_knowledge=kn, target=url)


def test_analyze_prompt_in_scope_hint_rendered_and_backcompat():
    cap = Capture(url="https://x.test/a", dom="<d/>", network_tail=[], step_index=0)
    seen = []

    class P:
        def complete(self, prompt, **kw):
            seen.append(prompt)
            return _reply_for("stop")

    _analyze(cap, goal="g", history=[], provider=P(), model="m")
    _analyze(cap, goal="g", history=[], provider=P(), model="m", in_scope_hint=None)
    _analyze(cap, goal="g", history=[], provider=P(), model="m",
             in_scope_hint="juice.test")
    # Breaks if None changes the prompt (back-compat) or the hint is dropped.
    assert seen[0] == seen[1]
    assert "IN SCOPE" not in seen[0]
    assert "IN SCOPE:" in seen[2] and "juice.test" in seen[2]


def test_out_of_scope_blocks_do_not_count_toward_no_progress():
    # Breaks if blocked out-of-scope steps increment no_progress again:
    # 5 blocks > no_progress_limit=4 would stop before the productive step.
    replies = [_nav_reply("https://evil.test/x")] * 5 + [
        _nav_reply("https://x.test/p", kn=["learned"]), _reply_for("stop")]
    provider = _SequenceProvider(replies)
    result = run_loop(
        "x.test", "g", scope_gate=_HostGate(), provider=provider,
        backend_factory=lambda: _NavBackend(), max_iterations=25,
        no_progress_limit=4, out_of_scope_limit=10, jitter_fn=lambda: 0,
        rate_tracker=RateTracker(k=100),
    )
    assert result.status == "completed"
    assert len(result.steps) == 7


def test_out_of_scope_limit_terminates_offscope_only_bot():
    # Breaks if there is no separate off-scope cap (infinite/max_iter loop).
    provider = _SequenceProvider([_nav_reply("https://evil.test/x")])
    result = run_loop(
        "x.test", "g", scope_gate=_HostGate(), provider=provider,
        backend_factory=lambda: _NavBackend(), max_iterations=50,
        no_progress_limit=4, out_of_scope_limit=6, jitter_fn=lambda: 0,
        rate_tracker=RateTracker(k=100),
    )
    assert result.status == "stopped"
    assert "off-scope" in result.why and "6" in result.why
    assert len(result.steps) == 6


def test_acted_new_url_resets_no_progress_same_url_does_not():
    # Breaks if a new acted URL stops resetting no_progress (distinct case
    # would stop at 4) or if same-URL navigation stops being counted.
    distinct = _SequenceProvider(
        [_nav_reply(f"https://x.test/p{i}") for i in range(6)] + [_reply_for("stop")])
    r1 = run_loop(
        "x.test", "g", scope_gate=_HostGate(), provider=distinct,
        backend_factory=lambda: _NavBackend(), max_iterations=25,
        no_progress_limit=4, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )
    assert r1.status == "completed"
    same = _SequenceProvider([_nav_reply("https://x.test/same")])
    r2 = run_loop(
        "x.test", "g", scope_gate=_HostGate(), provider=same,
        backend_factory=lambda: _NavBackend(), max_iterations=25,
        no_progress_limit=4, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )
    assert r2.status == "stopped"
    assert "no new knowledge" in r2.why


# --- IIV P0 review fixes: consecutive off-scope cap + seen-set identity ------


def test_out_of_scope_cap_is_consecutive_not_cumulative():
    # Breaks if out_of_scope_blocks is not reset on an acted step: 7 TOTAL
    # off-scope blocks interleaved with in-scope steps would stop at total=6.
    replies = []
    for i in range(7):
        replies.append(_nav_reply("https://evil.test/x"))
        replies.append(_nav_reply(f"https://x.test/p{i}", kn=["k"]))
    replies.append(_reply_for("stop"))
    result = run_loop(
        "x.test", "g", scope_gate=_HostGate(), provider=_SequenceProvider(replies),
        backend_factory=lambda: _NavBackend(), max_iterations=50,
        no_progress_limit=4, out_of_scope_limit=6, jitter_fn=lambda: 0,
        rate_tracker=RateTracker(k=100),
    )
    assert result.status == "completed"
    # ...but 6 IN A ROW still terminates with the off-scope why.
    replies = [_nav_reply("https://x.test/ok", kn=["k"])] + \
        [_nav_reply("https://evil.test/x")] * 10
    result = run_loop(
        "x.test", "g", scope_gate=_HostGate(), provider=_SequenceProvider(replies),
        backend_factory=lambda: _NavBackend(), max_iterations=50,
        no_progress_limit=4, out_of_scope_limit=6, jitter_fn=lambda: 0,
        rate_tracker=RateTracker(k=100),
    )
    assert result.status == "stopped" and "off-scope" in result.why


def test_ping_pong_targets_stop_on_no_progress():
    # Breaks if is_new_target compares only to the LAST target: A,B,A,B would
    # reset no_progress forever instead of stopping at the limit.
    replies = [_nav_reply("https://x.test/a"), _nav_reply("https://x.test/b")] * 10
    result = run_loop(
        "x.test", "g", scope_gate=_HostGate(), provider=_SequenceProvider(replies),
        backend_factory=lambda: _NavBackend(), max_iterations=25,
        no_progress_limit=4, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )
    assert result.status == "stopped" and "no new knowledge" in result.why
    assert len(result.steps) < 25


def test_query_toggle_targets_collapse_to_one_identity():
    # Breaks if the identity keeps the query string: /x?i=N would look new
    # every step and run all 25 iterations against effectively one endpoint.
    replies = [_nav_reply(f"https://x.test/x?i={i}") for i in range(30)]
    result = run_loop(
        "x.test", "g", scope_gate=_HostGate(), provider=_SequenceProvider(replies),
        backend_factory=lambda: _NavBackend(), max_iterations=25,
        no_progress_limit=4, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )
    assert result.status == "stopped" and "no new knowledge" in result.why
    assert len(result.steps) < 25


# --- IIV P0 review fix 3: seen-set key must distinguish hash-routed SPA screens


def _run_targets(replies, limit=4):
    return run_loop(
        "x.test", "g", scope_gate=_HostGate(), provider=_SequenceProvider(replies),
        backend_factory=lambda: _NavBackend(), max_iterations=25,
        no_progress_limit=limit, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )


def test_spa_hash_routes_are_distinct_identities():
    # Breaks if '#' is stripped: /#/login, /#/register... collapse to '/' and
    # the bot stalls on a hash-routed SPA (Juice Shop).
    routes = ["login", "register", "basket", "search", "about", "contact"]
    replies = [_nav_reply(f"https://x.test/#/{r}") for r in routes] + [_reply_for("stop")]
    assert _run_targets(replies).status == "completed"


def test_spa_route_ping_pong_stops():
    # Breaks if route repeats are treated as new (A,B,A,B resets forever).
    replies = [_nav_reply("https://x.test/#/a"), _nav_reply("https://x.test/#/b")] * 10
    r = _run_targets(replies)
    assert r.status == "stopped" and "no new knowledge" in r.why


def test_id_selector_target_keyed_raw_and_collapses():
    # Breaks if '#submit' is stripped to '' (or otherwise not keyed raw).
    from amaterasu.agent.perceive_think_act import _target_identity
    assert _target_identity("#submit") == "#submit"
    assert _target_identity("button.foo") == "button.foo"
    assert _target_identity("https://x.test/#/a?x=1") == _target_identity("https://x.test/#/a")
    assert _target_identity("https://x.test/p#section") == _target_identity("https://x.test/p")
    replies = [_reply_for("click", target="#submit")] * 10
    r = _run_targets(replies)
    assert r.status == "stopped" and "no new knowledge" in r.why


# --- anti-premature-stop + decision telemetry --------------------------------


class _RecordingSequenceProvider(_SequenceProvider):
    """Like _SequenceProvider, but keeps every prompt it was asked to
    complete() -- lets a test inspect what history tail the NEXT _analyze()
    call actually saw (i.e. whether a nudge step landed in it)."""

    def __init__(self, replies):
        super().__init__(replies)
        self.prompts: list[str] = []

    def complete(self, prompt, *, model, max_turns, timeout, tools_on):
        self.prompts.append(prompt)
        return super().complete(prompt, model=model, max_turns=max_turns,
                                 timeout=timeout, tools_on=tools_on)


def test_premature_stop_is_rejected_not_honored_immediately():
    # Breaks if a "stop" with zero prior acted steps ends the run right away:
    # this is the exact live-eval failure (iter0 navigate blocked out-of-scope,
    # iter1 stop -> surface_added=0). The loop must NOT end "completed" after
    # one step, and the rejection's nudge must land in the history tail the
    # next _analyze() call sees.
    provider = _RecordingSequenceProvider([_reply_for("stop")])
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=10,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        max_stop_rejections=3,
    )
    assert not (result.status == "completed" and len(result.steps) == 1)
    assert len(result.steps) > 1
    # The second (and later) prompt(s) must carry the nudge note, proving the
    # rejection step was appended to history before the next _analyze() call.
    assert len(provider.prompts) >= 2
    assert any("premature-stop" in p for p in provider.prompts[1:])


def test_stop_is_honored_immediately_after_one_real_action():
    # Breaks if a real in-scope action no longer lets "stop" end the run right
    # away (over-rejecting would waste budget and traffic for no reason).
    provider = _SequenceProvider([
        _reply_for("navigate", target="https://x.test/b"),
        _reply_for("stop"),
    ])
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=10,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
    )
    assert result.status == "completed"
    assert result.why == "model decided to stop"
    assert len(result.steps) == 2


def test_stop_rejection_cap_terminates_honestly_not_completed():
    # Breaks if there is no rejection cap (infinite loop until max_iterations,
    # or a dishonest "completed" status for a bot that never acted at all).
    provider = _SequenceProvider([_reply_for("stop")])  # repeats "stop" forever
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=25,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        max_stop_rejections=3,
    )
    assert result.status == "stopped"
    assert result.status != "completed"
    assert "without any in-scope action" in result.why
    # 3 rejected nudges + 1 honestly-accepted stop = 4 steps -- well short of
    # max_iterations=25, proving the rejection cap (not the iteration budget)
    # is what ended the run.
    assert len(result.steps) == 4


class _FakeEventLog:
    def __init__(self):
        self.events: list[tuple] = []

    def emit(self, name, **kwargs):
        self.events.append((name, kwargs))


def test_emit_step_telemetry_carries_target_and_truncated_rationale():
    # Breaks if _emit_step's detail dict drops target/rationale: the live-eval
    # diagnosis needed source-reading to find WHERE/WHY the bot acted because
    # neither was in events.jsonl.
    event_log = _FakeEventLog()
    long_rationale = "x" * 300
    decision = Decision(action="click", target="uid-9", value=None,
                        rationale=long_rationale, confidence=0.5,
                        new_knowledge=[])
    _emit_step(event_log, host="x.test", agent_id="a1", parent=None,
              step_index=0, decision=decision, acted=True, blocked_reason=None)
    assert len(event_log.events) == 1
    name, kwargs = event_log.events[0]
    assert name == "explore_step"
    detail = kwargs["detail"]
    assert detail["target"] == "uid-9"
    assert detail["rationale"] == long_rationale[:200]
    assert len(detail["rationale"]) <= 200


def test_emit_step_telemetry_handles_missing_target_rationale_gracefully():
    # Additive/never-raises: a decision-like object missing target/rationale
    # must not blow up telemetry.
    class _Bare:
        action = "wait"

    event_log = _FakeEventLog()
    _emit_step(event_log, host="x.test", agent_id=None, parent=None,
              step_index=0, decision=_Bare(), acted=False, blocked_reason=None)
    detail = event_log.events[0][1]["detail"]
    assert detail["target"] is None
    assert detail["rationale"] is None


class _RaisingProvider:
    calls = 0

    def complete(self, prompt, **kw):
        self.calls += 1
        raise RuntimeError("provider down")


_FAILING = None


def test_degraded_stop_is_not_rejected():
    # Breaks without the degraded-stop guard: a provider-error stop with
    # acted_count==0 must NOT be nudge-rejected 3x (that would burn
    # max_stop_rejections extra LLM calls). It still ends the loop with a
    # single honored step -- but only AFTER the bounded in-iteration retry
    # (see test_persistent_malformed_analyze_terminates_bounded) has
    # exhausted its attempts, so provider.calls == analyze_attempts, not 1.
    provider = _RaisingProvider()
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=10,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        analyze_attempts=3,
    )
    assert len(result.steps) == 1
    assert provider.calls == 3   # bounded retry, then honor the degraded stop
    assert result.steps[0]["decision"].rationale == "provider-error"


def test_degraded_analyze_retries_then_acts():
    # The dominant IIV blocker: DeepSeek-flash returns malformed JSON on the
    # FIRST _analyze() call of iteration 0 -> a degraded "stop" -> the bot
    # would honor it and never act (0 captured bodies). A one-off malformed
    # reply is transient LLM noise, not a provider outage: run_loop must RETRY
    # _analyze within the same iteration and, on the retry's valid decision,
    # actually act.
    provider = _SequenceProvider([
        "not json at all, just prose",                       # attempt 1: malformed
        _reply_for("click", new_knowledge=["f"], target="uid"),  # attempt 2: valid
    ])
    backend = _LoopBackend()
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=1,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        analyze_attempts=3,
    )
    assert provider.calls == 2                 # retried once, then got a valid reply
    assert len(result.steps) == 1
    assert result.steps[0]["acted"] is True    # the bot ACTED, did not degraded-stop
    assert result.steps[0]["decision"].action == "click"
    assert ("click", "uid") in backend.call_order


def test_persistent_malformed_analyze_terminates_bounded():
    # A real provider outage (every attempt degraded) must still terminate
    # cleanly -- no hang, no unbounded token burn. The in-iteration retry is
    # capped at analyze_attempts total; after that the degraded stop is honored.
    provider = _SequenceProvider(["not json at all"])  # repeats forever
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=10,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        analyze_attempts=2,
    )
    assert provider.calls == 2                 # exactly the cap -- bounded, no hang
    assert len(result.steps) == 1              # honored the degraded stop, no nudges
    assert result.steps[0]["decision"].rationale == "unparseable reply"


# --- relative-target resolution before the scope gate (eval-found block) ---
from amaterasu.agent.scope_gate import ScopeGate as _RealGate

_BASE = "http://localhost:3005"


def _local_gate():
    return _RealGate(["localhost"], [])


def _act_nav(target, gate=None, base=_BASE):
    backend = _ActBackend()
    r = _act(_nav_decision(target), backend, scope_gate=gate or _local_gate(),
             jitter_fn=lambda: 0, rate_tracker=RateTracker(), wander_state={},
             base=base)
    return r, backend


def test_relative_path_navigate_is_acted_not_blocked():
    # Breakage: bare "/app/login" has no host -> gate fail-closes out-of-scope.
    r, backend = _act_nav("/app/login")
    assert r["acted"] is True and r["blocked_reason"] is None
    assert backend.calls == [("navigate", "http://localhost:3005/app/login")]


def test_hash_route_navigate_is_acted():
    r, backend = _act_nav("/#/register")
    assert r["acted"] is True
    assert backend.calls == [("navigate", "http://localhost:3005/#/register")]


def test_path_relative_navigate_is_acted():
    r, _ = _act_nav("basket")
    assert r["acted"] is True


@pytest.mark.parametrize("target", [
    "https://evil.com/x", "//evil.com/x", "/\\evil.com", "\\/evil.com",
    "https:evil.com", "https://localhost@evil.com/x",
])
def test_bypass_targets_still_refused(target):
    # Breakage: naive urljoin(base, "//evil.com") -> http://evil.com (cross-origin).
    r, backend = _act_nav(target)
    assert r["acted"] is False
    assert r["blocked_reason"] == "out-of-scope"
    assert backend.calls == []


def test_absolute_in_scope_url_unchanged():
    r, backend = _act_nav("http://localhost:3005/x")
    assert r["acted"] is True
    assert backend.calls == [("navigate", "http://localhost:3005/x")]


def test_resolver_failure_fails_closed(monkeypatch):
    import amaterasu.agent.perceive_think_act as m

    def boom(*a, **k):
        raise ValueError("boom")
    monkeypatch.setattr(m, "urljoin", boom)
    r, backend = _act_nav("/app/login")
    assert r["acted"] is False and r["blocked_reason"] == "out-of-scope"
    assert backend.calls == []


def test_resolver_keeps_authority_targets_verbatim():
    for t in ("//evil.com", "https://evil.com", "/\\evil.com", "https:evil.com"):
        assert _resolve_in_scope_target(t, _BASE) == t
    assert _resolve_in_scope_target("/a", _BASE) == "http://localhost:3005/a"


# --- IIV blocker fix: raw degraded-reply instrumentation (Part 1) ----------


def test_analyze_degraded_unparseable_carries_truncated_raw_tail():
    # Breaks if a degraded (_R_UNPARSEABLE) Decision drops the raw reply: the
    # live diagnosis had to GUESS what flash returned. The tail must carry the
    # actual reply text AND the original length, bounded (never the whole blob).
    blob = "garbage prose not json " * 100
    provider = _FakeProvider(reply=blob)
    decision = _analyze(_capture_fixture(), goal="g", history=[],
                        provider=provider, model="m")
    assert decision.action == "stop"
    assert decision.rationale == "unparseable reply"
    assert decision.raw_reply_tail is not None
    assert "garbage prose" in decision.raw_reply_tail
    assert f"len={len(blob)}" in decision.raw_reply_tail
    # bounded: cap + a short "len=.. tail=" prefix, never the full blob
    assert len(decision.raw_reply_tail) <= _RAW_REPLY_TAIL_CAP + 40
    assert len(decision.raw_reply_tail) < len(blob)


def test_analyze_degraded_missing_field_carries_raw_tail():
    reply = '```json\n{"rationale": "no action field", "confidence": 0.5}\n```'
    provider = _FakeProvider(reply=reply)
    decision = _analyze(_capture_fixture(), goal="g", history=[],
                        provider=provider, model="m")
    assert decision.rationale  # degraded
    assert decision.raw_reply_tail is not None
    assert "no action field" in decision.raw_reply_tail


def test_analyze_clean_decision_has_no_raw_tail():
    reply = '```json\n{"action":"stop","rationale":"done","confidence":0.5}\n```'
    provider = _FakeProvider(reply=reply)
    decision = _analyze(_capture_fixture(), goal="g", history=[],
                        provider=provider, model="m")
    assert decision.action == "stop"
    assert decision.raw_reply_tail is None


def test_emit_step_surfaces_raw_reply_tail_on_degraded_only():
    log = _FakeEventLog()
    degraded = Decision(action="stop", target=None, value=None,
                        rationale="unparseable reply", confidence=0.0,
                        new_knowledge=[], raw_reply_tail="len=12 tail='xyz'")
    _emit_step(log, host="x.test", agent_id=None, parent=None, step_index=0,
               decision=degraded, acted=False, blocked_reason=None)
    assert log.events[0][1]["detail"]["raw_reply_tail"] == "len=12 tail='xyz'"
    # a clean decision carries no tail -> key is omitted entirely
    clean = Decision(action="click", target="uid", value=None, rationale="ok",
                     confidence=0.5, new_knowledge=[])
    _emit_step(log, host="x.test", agent_id=None, parent=None, step_index=1,
               decision=clean, acted=True, blocked_reason=None)
    assert "raw_reply_tail" not in log.events[1][1]["detail"]


def test_run_loop_degraded_step_emits_raw_reply_tail_into_events():
    # End-to-end: a consistently-malformed provider leaves the raw reply tail
    # on the explore_step event, so the NEXT eval run reveals the true failure
    # mode straight from events.jsonl.
    provider = _SequenceProvider(["totally not json, just prose"])
    log = _FakeEventLog()
    run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=5,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        analyze_attempts=1, event_log=log,
    )
    steps = [kw["detail"] for name, kw in log.events if name == "explore_step"]
    assert any("raw_reply_tail" in d and "not json" in d["raw_reply_tail"]
               for d in steps)


# --- IIV blocker fix: DOM cap before the model prompt (Part 2) -------------


def _dom_block_in(prompt: str) -> str:
    return prompt.split("CURRENT DOM:\n", 1)[1].split("\n\nRECENT HISTORY", 1)[0]


def test_trim_dom_bounds_minified_line_and_keeps_interactive_uid():
    # Minified single-line DOM with an interactive node buried in the middle:
    # the trim must stay within budget AND keep the uid-bearing node.
    big = "x" * 50000 + '<input uid="fld-1" name="q">' + "y" * 50000
    out = _trim_dom(big, 3000)
    assert len(out) <= 3000
    assert 'uid="fld-1"' in out


def test_trim_dom_passthrough_when_within_budget():
    dom = "<html><button uid='x'>go</button></html>"
    assert _trim_dom(dom, 10000) == dom


def test_analyze_trims_oversized_dom_but_keeps_interactive_node():
    budget = 2000
    filler = "<div>padding node nothing actionable here</div>\n" * 800
    # interactive node placed DEEP so only the interactive-node scan can save it
    dom = filler + '<button uid="submit-7">Place Order</button>\n' + filler
    assert len(dom) > budget
    provider = _FakeProvider(
        reply='```json\n{"action":"stop","rationale":"x","confidence":0.1}\n```')
    _analyze(Capture(url="u", dom=dom, network_tail=[], step_index=0),
             goal="g", history=[], provider=provider, model="m",
             dom_budget=budget)
    dom_in_prompt = _dom_block_in(provider.last_prompt)
    assert len(dom_in_prompt) <= budget
    assert 'uid="submit-7"' in dom_in_prompt


def test_analyze_small_dom_reaches_prompt_untouched():
    dom = "<html><button uid='go-1'>go</button></html>"
    provider = _FakeProvider(
        reply='```json\n{"action":"stop","rationale":"x","confidence":0.1}\n```')
    _analyze(Capture(url="u", dom=dom, network_tail=[], step_index=0),
             goal="g", history=[], provider=provider, model="m")
    assert dom in provider.last_prompt


# --- IIV blocker fix: tolerant JSON repair for the explore reply ------------

# The EXACT malformed reply DeepSeek-flash returned in a live eval run, captured
# off the degraded explore_step's raw_reply_tail. A correct, actionable decision
# whose ONLY defect is the UNQUOTED string value `"value":Test User One`. The
# sample is truncated at the final `confidence` field (the tail was cut off).
_UNQUOTED_BLOB_TRUNCATED = (
    '{ "action":"type", "target":"input[name=\'name\']", '
    '"value":Test User One, '
    '"rationale":"Start filling the name field with a plausible fake value '
    'to begin exploring forms.", "confidence": '
)

# Same reply, but the cut-off lands AFTER confidence, mid-`new_knowledge` — a
# fully-usable decision once the truncated trailing field is dropped.
_UNQUOTED_BLOB_TRUNCATED_AFTER_CONF = (
    '{ "action":"type", "target":"input[name=\'name\']", '
    '"value":Test User One, '
    '"rationale":"Start filling the name field.", '
    '"confidence":0.6, "new_knowledge":["the signup form is pres'
)

# A complete (not truncated) version of the same malformed reply.
_UNQUOTED_BLOB_COMPLETE = (
    '{ "action":"type", "target":"input[name=\'name\']", '
    '"value":Test User One, '
    '"rationale":"Start filling the name field.", '
    '"confidence":0.6, "new_knowledge":[] }'
)


def test_tolerant_parser_repairs_unquoted_value_blob():
    # (a) the tolerant parser turns the unquoted-value blob into the correct
    # dict with value == "Test User One". The exact live sample is truncated at
    # confidence, so the salvage keeps action/target/value/rationale.
    parsed = _repair_and_load(_UNQUOTED_BLOB_TRUNCATED)
    assert isinstance(parsed, dict)
    assert parsed["action"] == "type"
    assert parsed["target"] == "input[name='name']"
    assert parsed["value"] == "Test User One"


def test_tolerant_parser_truncated_after_confidence_yields_usable_decision():
    # (b1) truncated mid-new_knowledge (confidence intact) salvages a usable
    # action/target/value/confidence decision.
    parsed = _repair_and_load(_UNQUOTED_BLOB_TRUNCATED_AFTER_CONF)
    assert isinstance(parsed, dict)
    assert parsed["action"] == "type"
    assert parsed["value"] == "Test User One"
    assert parsed["confidence"] == 0.6


def test_tolerant_parser_repairs_single_quotes_and_trailing_comma():
    parsed = _repair_and_load(
        "{'action':'click', 'target':'uid-3', 'rationale':'go', "
        "'confidence':0.4, 'new_knowledge':[],}")
    assert parsed["action"] == "click"
    assert parsed["target"] == "uid-3"
    assert parsed["confidence"] == 0.4


def test_tolerant_parser_returns_none_for_genuine_garbage():
    assert _repair_and_load("not json at all, just prose") is None
    assert _repair_and_load("I was thinking { the answer is maybe") is None


def test_tolerant_extract_json_prefers_strict_for_valid_reply():
    reply = '```json\n{"action":"stop","rationale":"done","confidence":0.5}\n```'
    assert _tolerant_extract_json(reply) == {
        "action": "stop", "rationale": "done", "confidence": 0.5}


def test_analyze_repairs_unquoted_value_into_type_decision():
    # (c) _analyze with a provider returning the malformed-but-complete blob now
    # returns a clean `type` Decision (NOT a degraded _R_UNPARSEABLE stop).
    provider = _FakeProvider(reply=_UNQUOTED_BLOB_COMPLETE)
    decision = _analyze(_capture_fixture(), goal="g", history=[],
                        provider=provider, model="m")
    assert decision.action == "type"
    assert decision.target == "input[name='name']"
    assert decision.value == "Test User One"
    assert decision.rationale == "Start filling the name field."


def test_analyze_truncated_after_confidence_acts_not_degrades():
    provider = _FakeProvider(reply=_UNQUOTED_BLOB_TRUNCATED_AFTER_CONF)
    decision = _analyze(_capture_fixture(), goal="g", history=[],
                        provider=provider, model="m")
    assert decision.action == "type"
    assert decision.value == "Test User One"


def test_analyze_truncated_at_confidence_degrades_cleanly_not_unparseable():
    # (b2) truncated BEFORE confidence completes: the structure is salvaged but a
    # required field (confidence) is missing, so _analyze degrades on the
    # missing field -- NOT _R_UNPARSEABLE. Tolerance recovered the object; the
    # existing field validation still owns the verdict.
    from amaterasu.agent.perceive_think_act import _R_MISSING_FIELD, _R_UNPARSEABLE
    provider = _FakeProvider(reply=_UNQUOTED_BLOB_TRUNCATED)
    decision = _analyze(_capture_fixture(), goal="g", history=[],
                        provider=provider, model="m")
    assert decision.action == "stop"
    assert decision.rationale == _R_MISSING_FIELD
    assert decision.rationale != _R_UNPARSEABLE


def test_analyze_genuine_garbage_still_degrades_unparseable():
    # (d) tolerance must not mask a real failure: an un-recoverable reply still
    # degrades to _R_UNPARSEABLE.
    from amaterasu.agent.perceive_think_act import _R_UNPARSEABLE
    provider = _FakeProvider(reply="not json at all, just prose")
    decision = _analyze(_capture_fixture(), goal="g", history=[],
                        provider=provider, model="m")
    assert decision.action == "stop"
    assert decision.rationale == _R_UNPARSEABLE


def test_analyze_strict_valid_reply_parses_unchanged():
    # (e) a strict-valid reply is still parsed by the strict path, unchanged.
    reply = (
        '```json\n{"action":"click","target":"uid-5","value":null,'
        '"rationale":"ok","confidence":0.8,"new_knowledge":["x"]}\n```')
    provider = _FakeProvider(reply=reply)
    decision = _analyze(_capture_fixture(), goal="g", history=[],
                        provider=provider, model="m")
    assert decision.action == "click"
    assert decision.target == "uid-5"
    assert decision.value is None
    assert decision.new_knowledge == ["x"]


def test_analyze_prompt_hardens_double_quote_instruction():
    provider = _FakeProvider(
        reply='```json\n{"action":"stop","rationale":"x","confidence":0.1}\n```')
    _analyze(_capture_fixture(), goal="g", history=[], provider=provider, model="m")
    assert "double quotes" in provider.last_prompt
    assert "single" not in provider.last_prompt.lower() or "double quotes" in provider.last_prompt


# --- IIV body-capture: submit-attempt floor + form-aware steer (levers 1-3) --


class _FormBackend(_LoopBackend):
    """DOM always shows a fillable form -> the submit-floor applies and the
    `_analyze` form steer fires. Generic markup, not framework-specific."""

    def snapshot_dom(self):
        self.call_order.append(("snapshot_dom",))
        return ('<form action="/create">'
                '<input uid="name-1" name="name">'
                '<button uid="go" type="submit">Save</button></form>')


def test_dom_has_form_detects_form_elements_generically():
    assert _dom_has_form('<input name="q">')
    assert _dom_has_form("<TEXTAREA></TEXTAREA>")          # case-insensitive
    assert _dom_has_form("<select><option>a</option></select>")
    assert _dom_has_form('<div contenteditable="true"></div>')
    assert _dom_has_form('<button type="submit">x</button>')
    assert not _dom_has_form("<html><p>just prose, no form</p></html>")
    assert not _dom_has_form("")
    assert not _dom_has_form(None)


def test_stop_held_until_submit_attempted_when_form_present():
    # Lever 1: a wander/navigate satisfies the acted-floor, but with a form on
    # screen and NO submit tried, the stop must be nudged (not honored) until a
    # `submit` is attempted -- and the scripted type->submit must actually run.
    provider = _RecordingSequenceProvider([
        _reply_for("navigate", new_knowledge=["k1"], target="https://x.test/a"),
        _reply_for("navigate", new_knowledge=["k2"], target="https://x.test/b"),
        _reply_for("stop"),                         # premature: acted, never submitted
        _reply_for("type", target="name-1"),
        _reply_for("submit", target="go"),
        _reply_for("stop"),                         # now honored: a submit happened
    ])
    backend = _FormBackend()
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=25,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
        min_acted_before_stop=1, min_submits_before_stop=1, max_stop_rejections=3,
    )
    assert result.status == "completed"
    # the type -> submit sequence actually executed on the backend, in order
    assert ("fill", "name-1", None) in backend.call_order
    assert ("click", "go") in backend.call_order
    assert (backend.call_order.index(("fill", "name-1", None))
            < backend.call_order.index(("click", "go")))
    # the premature stop (4th prompt onward) carried the submit-nudge
    assert any("premature-stop" in p for p in provider.prompts[3:])


def test_form_present_but_unsubmittable_terminates_bounded_not_hang():
    # Lever 1 bound: a bot that acts but can never get a submit through still
    # stops honestly within max_stop_rejections -- no hang, honest "why".
    provider = _SequenceProvider([
        _reply_for("navigate", new_knowledge=["k"], target="https://x.test/a"),
        _reply_for("stop"),   # repeats forever -> never submits
    ])
    backend = _FormBackend()
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=25,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
        min_acted_before_stop=1, min_submits_before_stop=1, max_stop_rejections=3,
    )
    assert result.status == "stopped"
    assert "without submitting a form" in result.why
    # navigate + 3 nudged stops + 1 honest stop = 5, well under max_iterations=25
    assert len(result.steps) == 5


def test_submit_floor_does_not_apply_on_formless_screen():
    # A formless screen cannot be submitted to -> the submit-floor must NOT nudge
    # there; one real acted step lets a stop be honored at once (no false hang).
    provider = _SequenceProvider([
        _reply_for("navigate", new_knowledge=["k"], target="https://x.test/b"),
        _reply_for("stop"),
    ])
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: _LoopBackend(), max_iterations=10,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(),
        min_acted_before_stop=1, min_submits_before_stop=1,
    )
    assert result.status == "completed"
    assert len(result.steps) == 2


def test_analyze_injects_form_fill_steer_when_form_present():
    # Lever 2: with a form on screen, the prompt explicitly tells the model to
    # type into a field then submit, not navigate away.
    form_dom = '<form><input uid="f1" name="q"></form>'
    provider = _FakeProvider(
        reply='```json\n{"action":"stop","rationale":"x","confidence":0.1}\n```')
    _analyze(Capture(url="u", dom=form_dom, network_tail=[], step_index=0),
             goal="g", history=[], provider=provider, model="m")
    assert "FORM or input field is PRESENT" in provider.last_prompt
    assert "submit" in provider.last_prompt.lower()


def test_analyze_omits_form_steer_when_no_form_present():
    # Back-compat: a formless screen's prompt is unchanged (no form steer).
    provider = _FakeProvider(
        reply='```json\n{"action":"stop","rationale":"x","confidence":0.1}\n```')
    _analyze(Capture(url="u", dom="<html><p>just prose</p></html>",
                     network_tail=[], step_index=0),
             goal="g", history=[], provider=provider, model="m")
    assert "FORM or input field is PRESENT" not in provider.last_prompt


def test_trim_dom_preserves_form_input_textarea_select_submit_nodes():
    # Lever 3: a large DOM whose form elements sit deep must still surface them
    # (and a uid on an input) in the trimmed prompt -- the bot can only type into
    # a field it can see.
    big = ("x" * 40000
           + '<form action="/create">'
           + '<input uid="in-1" name="title">'
           + '<textarea uid="ta-1" name="body"></textarea>'
           + '<select uid="sel-1" name="cat"></select>'
           + '<button uid="btn-1" type="submit">Save</button>'
           + "</form>"
           + "y" * 40000)
    out = _trim_dom(big, 3000)
    assert len(out) <= 3000
    assert 'uid="in-1"' in out        # the input's uid survives (can be typed into)
    assert "<textarea" in out
    assert "<select" in out
    assert 'type="submit"' in out or "<button" in out


@pytest.mark.parametrize("target", [
    "https://evil.com\\@localhost", "http://evil.com\\@localhost",
    "https://evil.com\\@localhost/path", "https://evil.com\twhatever@localhost",
    "https://localhost\r\n@evil.com", "localhost:80.evil.com",
    "javascript:alert(1)", " https://localhost/x",
])
def test_parser_differential_targets_failclosed_without_gate(target):
    class _AllowAll:
        def allows(self, x):
            self.called = True
            return True
    gate = _AllowAll()
    r, backend = _act_nav(target, gate=gate)
    assert r["acted"] is False and r["blocked_reason"] == "out-of-scope"
    assert backend.calls == [] and not hasattr(gate, "called")


# --- IIV round 2: deterministic forced-submit of a filled-but-unsubmitted form
#
# Live diagnosis (second IIV fix round): the explore_bot now `type`s into form
# fields (the submit-floor + form steer landed) but then navigates/clicks away
# or exhausts its iteration budget WITHOUT ever issuing a `submit`, so no
# POST/PUT/PATCH fires and `battery_iiv_bodies` stays 0. The fix: once the bot
# has typed into a form, run_loop deterministically forces exactly ONE `submit`
# of that form (through the SAME scope/rate/safety _act gate) before honoring a
# move that leaves the form (navigate/wait/stop) AND at iteration-budget
# exhaustion. `_FormBackend` (above) renders a form with a submit button
# uid="go"; _find_submit_target picks that button, not the "name-1" input.

from amaterasu.agent.perceive_think_act import _find_submit_target  # noqa: E402


def test_find_submit_target_picks_the_submit_button_not_the_input():
    # Generic (no juice-shop selectors): the <button type=submit> uid is
    # returned, never the preceding <input>'s uid.
    dom = ('<form><input uid="fld-1" name="q">'
           '<button uid="btn-1" type="submit">Go</button></form>')
    assert _find_submit_target(dom) == "btn-1"
    # the production _FormBackend form resolves to its submit button
    assert _find_submit_target(_FormBackend().snapshot_dom()) == "go"
    # a11y-tree style node on its own line with a role=button marker
    assert _find_submit_target('row\nbutton "Save" uid="b7" role="button"\nrow') == "b7"
    # no submittable control present -> None (caller falls back to typed field)
    assert _find_submit_target('<div><input uid="x1"></div>') is None
    assert _find_submit_target("") is None
    assert _find_submit_target(None) is None


def test_type_then_navigate_forces_submit_before_leaving_form():
    # The exact live gap: type into a form, then try to navigate away. A `submit`
    # (click on the form's submit button) MUST be dispatched; the navigate-away
    # is intercepted (not honored this step).
    backend = _FormBackend()
    provider = _SequenceProvider([
        _reply_for("type", target="name-1"),
        _reply_for("navigate", target="https://x.test/elsewhere"),
        _reply_for("stop"),
    ])
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=10,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )
    assert ("fill", "name-1", None) in backend.call_order
    assert ("click", "go") in backend.call_order            # forced submit fired
    assert (backend.call_order.index(("fill", "name-1", None))
            < backend.call_order.index(("click", "go")))    # fill, THEN submit
    # the navigate-away was intercepted, not dispatched
    assert ("navigate", "https://x.test/elsewhere") not in backend.call_order
    assert any(getattr(s["decision"], "action", None) == "submit"
               for s in result.steps)


def test_type_then_budget_exhaustion_forces_final_submit():
    # The bot types into the form every iteration and never submits; when the
    # iteration budget runs out, a final forced submit must still fire.
    backend = _FormBackend()
    provider = _SequenceProvider([_reply_for("type", target="name-1")])
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=3,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )
    assert result.status == "stopped"
    assert ("click", "go") in backend.call_order            # final forced submit
    assert sum(1 for s in result.steps
               if getattr(s["decision"], "action", None) == "submit") == 1


def test_forced_submit_refused_by_scope_is_recorded_and_does_not_loop():
    # A scope/safety-refused forced submit is recorded (acted=False, out-of-scope)
    # and never retried in a loop.
    backend = _FormBackend()
    provider = _SequenceProvider([
        _reply_for("type", target="name-1"),
        _reply_for("wait"),
    ])
    gate = _FakeGate(allowed=False)
    result = run_loop(
        "x.test", "g", scope_gate=gate, provider=provider,
        backend_factory=lambda: backend, max_iterations=4,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )
    assert ("click", "go") not in backend.call_order        # refused: never dispatched
    forced = [s for s in result.steps
              if getattr(s["decision"], "action", None) == "submit"]
    assert len(forced) == 1                                  # one attempt, no loop
    assert forced[0]["acted"] is False
    assert forced[0]["blocked_reason"] == "out-of-scope"
    assert len(result.steps) <= 4                            # bounded, no hang


def test_no_type_means_no_forced_submit():
    # Without any type (nothing filled), no spurious submit is forced even across
    # navigate -> stop on a formless screen.
    backend = _LoopBackend()  # default dom has no form
    provider = _SequenceProvider([
        _nav_reply("https://x.test/a", kn=["k1"]),
        _reply_for("stop"),
    ])
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=6,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )
    assert not any(getattr(s["decision"], "action", None) == "submit"
                   for s in result.steps)
    assert ("click", "go") not in backend.call_order
    assert result.status == "completed"


def test_forced_submit_post_body_is_offered_to_on_request():
    # End-to-end: the POST fired by the forced submit is observed and offered to
    # the on_request body-capture hook (this is what feeds battery_iiv_bodies).
    class _SubmitEmittingBackend(_FormBackend):
        def __init__(self):
            super().__init__()
            self._net = []

        def observe_network(self, since=None):
            return list(self._net)

        def click(self, uid):
            super().click(uid)
            self._net.append({"reqid": 99, "method": "POST",
                              "url": "https://x.test/api/thing", "status": 200})

    backend = _SubmitEmittingBackend()
    seen = []
    provider = _SequenceProvider([
        _reply_for("type", target="name-1"),
        _reply_for("navigate", target="https://x.test/elsewhere"),
        _reply_for("stop"),
    ])
    run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=10,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
        on_request=lambda b, row: seen.append(row),
    )
    assert any(r.get("method") == "POST" and r.get("reqid") == 99 for r in seen)


def test_model_chosen_submit_clears_pending_no_double_submit():
    # If the model itself submits after typing, pending is cleared -> the loop
    # does NOT force a second (duplicate) submit afterwards.
    backend = _FormBackend()
    provider = _SequenceProvider([
        _reply_for("type", target="name-1"),
        _reply_for("submit", target="go"),
        _reply_for("navigate", target="https://x.test/next"),
        _reply_for("stop"),
    ])
    result = run_loop(
        "x.test", "g", scope_gate=_gate_allow_all(), provider=provider,
        backend_factory=lambda: backend, max_iterations=10,
        no_progress_limit=10, jitter_fn=lambda: 0, rate_tracker=RateTracker(k=100),
    )
    # exactly one submit step total (the model's own), no forced duplicate
    assert sum(1 for s in result.steps
               if getattr(s["decision"], "action", None) == "submit") == 1
    # the navigate after the real submit IS honored (pending was cleared)
    assert ("navigate", "https://x.test/next") in backend.call_order
