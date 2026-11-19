"""Tests for agent/explore_bot.py — explore_host(), the active-exploration
mini-bot built on perceive_think_act.run_loop (Task 5/6). All tests inject a
fake run_loop and fake Subdomain-like `sd` object; nothing here touches a
real browser backend, provider, or state.json."""
from __future__ import annotations

from amaterasu.agent.explore_bot import explore_host
from amaterasu.agent.perceive_think_act import Decision, LoopResult


class _FakeSubdomain:
    def __init__(self):
        self.surface_calls: list[list[dict]] = []
        self.suspected_calls: list[list[dict]] = []
        self.state: dict = {}

    def add_surface(self, items):
        self.surface_calls.append(list(items))

    def set_suspected(self, items):
        self.suspected_calls.append(list(items))


class _FakeScopeGate:
    def allows(self, url):
        return True


class _FakeProvider:
    pass


def _step(action, target=None, acted=True, blocked_reason=None):
    decision = Decision(action=action, target=target, value=None,
                        rationale="r", confidence=0.5, new_knowledge=[])
    return {
        "capture_summary": target or "",
        "decision": decision,
        "acted": acted,
        "blocked_reason": blocked_reason,
    }


def test_explore_host_wanders_before_first_write_action():
    calls = []

    def fake_run_loop(host, goal, **kwargs):
        calls.append(goal)
        return LoopResult(status="completed", steps=[], knowledge=[],
                           cost_usd=0.0, why="model decided to stop")

    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                  sd=_FakeSubdomain(), run_loop_fn=fake_run_loop)

    assert len(calls) == 1
    goal = calls[0].lower()
    assert "browse" in goal or "visit other screens" in goal or "wander" in goal


def test_goal_prefers_visible_dom_elements_over_guessed_urls():
    # Breaks if the goal stops steering the bot away from inventing REST-ish
    # paths (e.g. /products, /orders/123) that don't exist on the target SPA —
    # it must click/use elements actually present in the captured DOM instead.
    calls = []

    def fake_run_loop(host, goal, **kwargs):
        calls.append(goal)
        return LoopResult(status="completed", steps=[], knowledge=[],
                           cost_usd=0.0, why="model decided to stop")

    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                  sd=_FakeSubdomain(), run_loop_fn=fake_run_loop)

    goal = calls[0].lower()
    assert "you do not know this app's url structure" in goal
    assert "do not guess or invent rest-ish paths" in goal
    assert ("prefer clicking a link or button that is actually present and "
            "visible in the current captured dom") in goal


def test_goal_requires_filling_fields_before_submit():
    # Breaks if the goal no longer spells out that a create flow needs `type`
    # into each field + a `submit` — without this, the bot only navigates/clicks
    # (GET-only) and never fires a write request for the IIV battery to capture.
    calls = []

    def fake_run_loop(host, goal, **kwargs):
        calls.append(goal)
        return LoopResult(status="completed", steps=[], knowledge=[],
                           cost_usd=0.0, why="model decided to stop")

    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                  sd=_FakeSubdomain(), run_loop_fn=fake_run_loop)

    goal = calls[0].lower()
    assert "creating something requires filling in the form" in goal
    assert "navigation alone never creates anything" in goal
    assert "use `type` to fill each relevant input field" in goal
    assert "then `submit` the form" in goal


# --- B1: explore_bot request-body capture -----------------------------------
from amaterasu.agent.explore_bot import _make_body_capturer  # noqa: E402


class _FakeCDPBackend:
    """Returns a real request body for a known reqid (the CDP shape)."""
    def __init__(self, body, headers=None):
        self._body = body
        self._headers = headers or {"Content-Type": "application/json"}

    def get_request(self, reqid):
        return {"url": "http://x.test/api/Users", "headers": self._headers,
                "body": self._body}


class _FakeAgentBrowserBackend:
    """agent-browser shape: URL only, no body (degrade path)."""
    def get_request(self, reqid):
        return {"url": "http://x.test/api/Users", "headers": {}}


def _net_row(method="POST", url="http://x.test/api/Users", reqid=7):
    return {"reqid": reqid, "method": method, "url": url, "status": 200}


def test_body_capturer_persists_shape_never_raw(tmp_path):
    # Security review F1/F2: a header VALUE (X-Session, not one of the 7
    # well-known identity names) and a query-string secret must both be
    # absent from the persisted row, never just the raw body.
    cap = _make_body_capturer(tmp_path, "x.test", scope_gate=_FakeScopeGate())
    query_secret = "QUERYSECRET" * 4  # >=40 chars -> always redacted by _looks_secret
    url = f"http://x.test/api/Users?token={query_secret}"
    backend = _FakeCDPBackend(
        '{"email":"a@b.co","password":"SUPERSECRET123"}',
        headers={"Content-Type": "application/json", "X-Session": "SESSIONSECRET"},
    )
    cap(backend, _net_row(url=url))
    f = tmp_path / "replay" / "explore" / "x.test.jsonl"
    assert f.exists()
    raw = f.read_text()
    assert "SUPERSECRET123" not in raw          # the raw credential value never lands
    assert "a@b.co" not in raw
    assert "SESSIONSECRET" not in raw           # F1: no header VALUE lands on disk
    assert query_secret not in raw              # F2: no query-string secret lands on disk
    import json as _j
    row = _j.loads(raw.splitlines()[0])
    assert row["body_shape"] == {"email": "str", "password": "str"}
    assert row["method"] == "POST"
    assert "body" not in row                     # no raw-body field at all
    assert row["headers"]["X-Session"] == ""      # the header NAME may survive...
    # ...except Content-Type, whose VALUE is the one deliberate exception
    # (corpus.py's own module docstring: "parsed into its own field... never
    # a credential") -- the post-explore_bot IIV content-type gate needs it.
    assert row["headers"]["Content-Type"] == "application/json"


def test_body_capturer_dedups_by_method_and_url(tmp_path):
    cap = _make_body_capturer(tmp_path, "x.test", scope_gate=_FakeScopeGate())
    b = _FakeCDPBackend('{"a":1}')
    cap(b, _net_row()); cap(b, _net_row())
    f = tmp_path / "replay" / "explore" / "x.test.jsonl"
    assert len(f.read_text().splitlines()) == 1


def test_body_capturer_skips_when_no_body_agent_browser(tmp_path):
    cap = _make_body_capturer(tmp_path, "x.test", scope_gate=_FakeScopeGate())
    cap(_FakeAgentBrowserBackend(), _net_row())
    assert not (tmp_path / "replay" / "explore" / "x.test.jsonl").exists()


def test_body_capturer_drops_out_of_scope(tmp_path):
    class _Deny:
        def allows(self, url):
            return False
    cap = _make_body_capturer(tmp_path, "x.test", scope_gate=_Deny())
    cap(_FakeCDPBackend('{"a":1}'), _net_row(url="http://evil.test/x"))
    assert not (tmp_path / "replay" / "explore" / "x.test.jsonl").exists()


def test_explore_host_threads_on_request_only_with_apex_dir():
    seen = {}

    def fake_run_loop(host, goal, **kwargs):
        seen["on_request"] = kwargs.get("on_request", "MISSING")
        return LoopResult(status="completed", steps=[], knowledge=[],
                           cost_usd=0.0, why="stop")

    # no apex_dir -> hook is None
    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                 sd=_FakeSubdomain(), run_loop_fn=fake_run_loop)
    assert seen["on_request"] is None

    # apex_dir set -> a real callable hook is threaded
    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                 sd=_FakeSubdomain(), run_loop_fn=fake_run_loop, apex_dir="/tmp/x")
    assert callable(seen["on_request"])


def test_explore_host_stops_after_flow_cap_reached():
    calls = []

    def fake_run_loop(host, goal, **kwargs):
        calls.append(goal)
        return LoopResult(status="completed", steps=[], knowledge=[],
                           cost_usd=0.0, why="model decided to stop")

    result = explore_host("x.test", scope_gate=_FakeScopeGate(),
                          provider=_FakeProvider(), sd=_FakeSubdomain(),
                          run_loop_fn=fake_run_loop, flow_cap=1)

    assert len(calls) == 1
    assert result["status"] == "completed"


def test_explore_host_writes_discovered_surface_with_discovered_via_tag():
    steps = [
        _step("navigate", target="https://x.test/new-page", acted=True),
    ]

    def fake_run_loop(host, goal, **kwargs):
        return LoopResult(status="completed", steps=steps, knowledge=[],
                           cost_usd=0.0, why="model decided to stop")

    sd = _FakeSubdomain()
    result = explore_host("x.test", scope_gate=_FakeScopeGate(),
                          provider=_FakeProvider(), sd=sd,
                          run_loop_fn=fake_run_loop)

    assert sd.surface_calls, "add_surface was never called"
    written = sd.surface_calls[0]
    assert len(written) == 1
    assert written[0]["discovered_via"] == "active_exploration"
    assert written[0]["url"] == "https://x.test/new-page"
    assert result["surface_added"] == 1


def test_explore_host_writes_hypothesis_to_suspected():
    steps = []
    knowledge = [
        "price field editable post-creation with no observed bounds check",
    ]

    def fake_run_loop(host, goal, **kwargs):
        return LoopResult(status="completed", steps=steps, knowledge=knowledge,
                           cost_usd=0.0, why="model decided to stop")

    sd = _FakeSubdomain()
    result = explore_host("x.test", scope_gate=_FakeScopeGate(),
                          provider=_FakeProvider(), sd=sd,
                          run_loop_fn=fake_run_loop)

    assert sd.suspected_calls, "set_suspected was never called"
    written = sd.suspected_calls[-1]
    assert len(written) == 1
    entry = written[0]
    assert entry["vuln_class"]
    assert entry["signal"] == knowledge[0]
    assert entry["confidence"] <= 0.3
    assert "evidence" in entry
    assert result["suspected_added"] == 1


def test_explore_host_merges_new_suspected_with_existing_triage_entries():
    """set_suspected is a full REPLACE of state['suspected'] (blackboard.py), not
    a merge. explore_host must read-merge-dedup so it never clobbers triage's
    suspected signal for this host (Finding 1 of the final whole-branch review)."""
    existing_entry = {"vuln_class": "sqli", "signal": "triage-derived signal",
                       "confidence": 0.6}
    sd = _FakeSubdomain()
    sd.state["suspected"] = [existing_entry]

    knowledge = [
        "price field editable post-creation with no observed bounds check",
    ]

    def fake_run_loop(host, goal, **kwargs):
        return LoopResult(status="completed", steps=[], knowledge=knowledge,
                           cost_usd=0.0, why="model decided to stop")

    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                  sd=sd, run_loop_fn=fake_run_loop)

    assert sd.suspected_calls, "set_suspected was never called"
    written = sd.suspected_calls[-1]
    assert existing_entry in written, (
        "triage's pre-existing suspected entry was clobbered")
    assert any(e.get("signal") == knowledge[0] for e in written), (
        "the bot's own new hypothesis is missing from the merged list")
    assert len(written) == 2


def test_explore_host_degrades_cleanly_on_run_loop_error():
    def fake_run_loop(host, goal, **kwargs):
        return LoopResult(status="error", steps=[], knowledge=[],
                           cost_usd=0.0, why="backend open failed: boom")

    result = explore_host("x.test", scope_gate=_FakeScopeGate(),
                          provider=_FakeProvider(), sd=_FakeSubdomain(),
                          run_loop_fn=fake_run_loop)

    assert result["status"] == "error"
    assert result["surface_added"] == 0
    assert result["suspected_added"] == 0
    assert "why" in result


def test_explore_host_forwards_in_scope_hint_and_flow_cap_default_2():
    # Breaks if the hint stops being forwarded or flow_cap default reverts to 1.
    kwargs_seen = []

    def fake_run_loop(host, goal, **kwargs):
        kwargs_seen.append(kwargs)
        return LoopResult(status="stopped", steps=[], knowledge=[],
                           cost_usd=0.0, why="x")

    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                  sd=_FakeSubdomain(), run_loop_fn=fake_run_loop)
    assert len(kwargs_seen) == 2
    assert all(k.get("in_scope_hint") for k in kwargs_seen)


def test_explore_host_threads_stop_knobs_and_defaults_min_acted_to_1():
    # Breaks if explore_host drops the threading to run_loop_fn or flips the
    # production default of min_acted_before_stop to 0.
    seen = []

    def fake_run_loop(host, goal, **kwargs):
        seen.append(kwargs)
        return LoopResult(status="completed", steps=[], knowledge=[],
                           cost_usd=0.0, why="x")

    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                 sd=_FakeSubdomain(), run_loop_fn=fake_run_loop)
    assert seen[0]["min_acted_before_stop"] == 1
    assert seen[0]["max_stop_rejections"] == 3
    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                 sd=_FakeSubdomain(), run_loop_fn=fake_run_loop,
                 min_acted_before_stop=2, max_stop_rejections=5)
    assert seen[1]["min_acted_before_stop"] == 2
    assert seen[1]["max_stop_rejections"] == 5


def test_explore_host_threads_min_submits_before_stop_default_1():
    # Breaks if explore_host drops the submit-floor threading or flips its
    # production default of min_submits_before_stop away from 1.
    seen = []

    def fake_run_loop(host, goal, **kwargs):
        seen.append(kwargs)
        return LoopResult(status="completed", steps=[], knowledge=[],
                           cost_usd=0.0, why="x")

    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                 sd=_FakeSubdomain(), run_loop_fn=fake_run_loop)
    assert seen[0]["min_submits_before_stop"] == 1
    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                 sd=_FakeSubdomain(), run_loop_fn=fake_run_loop,
                 min_submits_before_stop=0)
    assert seen[1]["min_submits_before_stop"] == 0


def test_step_to_endpoint_skips_submit_uid():
    from amaterasu.agent.explore_bot import _step_to_endpoint
    from amaterasu.agent.perceive_think_act import Decision
    d = Decision(action="submit", target="e12", value=None, rationale="", confidence=0.5, new_knowledge=[])
    assert _step_to_endpoint({"decision": d, "acted": True}, "localhost") is None


def test_step_to_endpoint_resolves_relative_navigate(monkeypatch):
    from amaterasu.agent.explore_bot import _step_to_endpoint
    from amaterasu.agent.perceive_think_act import Decision
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3005")
    d = Decision(action="navigate", target="/app/login", value=None, rationale="", confidence=0.5, new_knowledge=[])
    ep = _step_to_endpoint({"decision": d, "acted": True}, "localhost")
    assert ep is not None
    assert "localhost:3005" in str(ep.get("url")) and ep["url"] != "/app/login"
