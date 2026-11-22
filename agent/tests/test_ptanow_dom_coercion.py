"""Anti-regression: a backend whose snapshot_dom() returns a structured MCP
result (dict / list), not a str, must not crash the perceive-think-act loop.

Root cause (fixed by `_coerce_dom_text` at the single `_capture` boundary): the
real backends return the raw result of an MCP tool call
(`CDPBackend.snapshot_dom -> self._live.call("take_snapshot", {})`,
`AgentBrowserBackend.snapshot_dom -> self._session.call("agent_browser_snapshot",
{})`). An MCP tool result is frequently structured JSON (a dict/list), not a str.
A dict `dom` flowed into `_trim_dom`/`_dom_chunks`/`_find_submit_target` which do
`dom.split("\n")` -> `AttributeError: 'dict' object has no attribute 'split'`,
caught by the loop's outer fail-safe but killing that explore step (the bot
captured nothing, never found/clicked/filled a real DOM element).
"""
import json

from amaterasu.agent.perceive_think_act import (
    Capture,
    LoopResult,
    RateTracker,
    _capture,
    _coerce_dom_text,
    run_loop,
)


class _DictDomBackend:
    """Backend whose snapshot_dom() returns a raw (unstringified) MCP result."""

    def __init__(self, dom, url="https://x.test/a"):
        self._dom = dom
        self._url = url
        self.call_order = []

    def current_url(self):
        return self._url

    def snapshot_dom(self):
        self.call_order.append(("snapshot_dom",))
        return self._dom

    def observe_network(self, since=None):
        return []

    def navigate(self, url):
        self.call_order.append(("navigate", url))

    def click(self, uid):
        self.call_order.append(("click", uid))

    def fill(self, uid, value):
        self.call_order.append(("fill", uid, value))

    def set_cookies(self, cookies, domain):
        return 0

    def close(self):
        self.call_order.append(("close",))


class _FakeGate:
    def __init__(self, allowed=True):
        self._allowed = allowed

    def allows(self, host_or_url):
        return self._allowed


class _SequenceProvider:
    def __init__(self, replies):
        self._replies = list(replies)
        self.calls = 0

    def complete(self, prompt, *, model, max_turns, timeout, tools_on):
        reply = self._replies[min(self.calls, len(self._replies) - 1)]
        self.calls += 1
        return reply


def _reply_for(action, new_knowledge=None, target=None):
    return json.dumps({
        "action": action,
        "target": target,
        "value": None,
        "rationale": "r",
        "confidence": 0.5,
        "new_knowledge": new_knowledge or [],
    })


_MCP_ENVELOPE = {
    "content": [{"type": "text",
                 "text": "<button uid=b1>Save</button>"}]}


# --- _coerce_dom_text unit coverage ----------------------------------------

def test_coerce_passes_str_through_unchanged():
    assert _coerce_dom_text("<html>ok</html>") == "<html>ok</html>"


def test_coerce_none_to_empty_string():
    assert _coerce_dom_text(None) == ""


def test_coerce_plain_dict_is_str_and_preserves_keys():
    out = _coerce_dom_text({"a": 1})
    assert isinstance(out, str)
    assert "a" in out and "1" in out


def test_coerce_mcp_envelope_keeps_interactive_markers():
    out = _coerce_dom_text(_MCP_ENVELOPE)
    assert isinstance(out, str)
    assert "uid=b1" in out
    assert "<button" in out


def test_coerce_list_of_text_parts():
    raw = [{"type": "text", "text": "<input name=q>"},
           {"type": "text", "text": "<button uid=b1>Go</button>"}]
    out = _coerce_dom_text(raw)
    assert isinstance(out, str)
    assert "<input" in out and "uid=b1" in out


def test_coerce_never_raises_on_weird_object():
    class _Weird:
        def __repr__(self):
            return "<weird>"
    out = _coerce_dom_text(_Weird())
    assert isinstance(out, str)


# --- _capture boundary ------------------------------------------------------

def test_capture_coerces_plain_dict_dom_to_str():
    cap = _capture(_DictDomBackend({"a": 1}), step_index=0)
    assert isinstance(cap, Capture)
    assert isinstance(cap.dom, str)  # never a dict


def test_capture_coerces_mcp_envelope_and_preserves_markers():
    cap = _capture(_DictDomBackend(_MCP_ENVELOPE), step_index=0)
    assert isinstance(cap.dom, str)
    assert "uid=b1" in cap.dom
    assert "<button" in cap.dom


# --- end-to-end: the crash path is closed -----------------------------------

def test_run_loop_with_dict_dom_backend_does_not_crash_and_steps():
    provider = _SequenceProvider([
        _reply_for("click", new_knowledge=["fact"], target="uid"),
        _reply_for("stop"),
    ])
    result = run_loop(
        "x.test", "find bugs", scope_gate=_FakeGate(allowed=True),
        provider=provider,
        backend_factory=lambda: _DictDomBackend(_MCP_ENVELOPE),
        max_iterations=25, no_progress_limit=10, jitter_fn=lambda: 0,
        rate_tracker=RateTracker(),
    )
    assert isinstance(result, LoopResult)
    assert result.status != "error"
    assert len(result.steps) >= 1
