"""Perceive + analyze stages for the perceive-think-act loop (Track 1).

`_capture` snapshots what the browser currently shows: URL, DOM text, and a
tail of recent network activity. It fails safe in the same style as
lightpanda_probe.py: each backend call has its own try/except and degrades to
an empty value, and nothing is ever raised into the caller.

`_analyze` is the single LLM judgment call: given a `Capture` + the hunt goal
+ a bounded tail of prior-step history, it asks the model for exactly one
next `Decision` as fenced JSON (same "ONE action as JSON, nothing else"
convention as `copilot.decide_action` — see that function for the style
model). Any provider exception, unparseable reply, or a reply missing a
required field degrades to a clean stop `Decision`; nothing is ever raised
into the caller.
"""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field

from amaterasu.agent.crawl import normalize_path
from amaterasu.agent.dispatch import extract_json


@dataclass
class Capture:
    url: str
    dom: str
    network_tail: list[dict]
    step_index: int


def _capture(backend, *, step_index: int, since=None) -> Capture:
    try:
        url = backend.current_url()
    except Exception:
        url = ""
    try:
        dom = backend.snapshot_dom()
    except Exception:
        dom = ""
    try:
        network_tail = backend.observe_network(since=since)
    except Exception:
        network_tail = []
    return Capture(url=url, dom=dom, network_tail=network_tail, step_index=step_index)


_ACTIONS = ("click", "type", "navigate", "submit", "wait", "stop")
_HISTORY_TAIL = 8


@dataclass
class Decision:
    action: str
    target: str | None
    value: str | None
    rationale: str
    confidence: float
    new_knowledge: list[str]


def _analyze(capture: Capture, *, goal: str, history: list[dict], provider, model: str) -> Decision:
    tail = (history or [])[-_HISTORY_TAIL:]
    prompt = (
        "You are hunting one goal in a web application, one step at a time. "
        "Return ONE next decision as JSON, nothing else. Schema: "
        '{"action":"click|type|navigate|submit|wait|stop", '
        '"target":"<uid or selector, if applicable>", '
        '"value":"<text to type/submit, if applicable>", '
        '"rationale":"<one line>", "confidence":<0.0-1.0>, '
        '"new_knowledge":["<fact learned this step, if any>"]}. '
        'Use "stop" when the goal is met or you are stuck. '
        "Choosing to navigate to an adjacent or intermediate in-scope screen "
        "instead of the most direct path toward the goal is a legitimate "
        "decision, not a failure to find the shortest route -- non-linear "
        "navigation is a valid option when it helps you learn the app or "
        "reach the goal another way.\n\n"
        f"GOAL: {goal}\n\n"
        f"CURRENT URL: {capture.url}\n\n"
        f"CURRENT DOM:\n{capture.dom}\n\n"
        f"RECENT HISTORY (last {_HISTORY_TAIL} steps):\n{tail}\n"
    )
    try:
        text = provider.complete(prompt, model=model or "", max_turns=1,
                                 timeout=120, tools_on=False)
        decision = extract_json(text)
    except Exception:
        return Decision(action="stop", target=None, value=None,
                        rationale="provider-error", confidence=0.0,
                        new_knowledge=[])
    if not isinstance(decision, dict):
        return Decision(action="stop", target=None, value=None,
                        rationale="unparseable reply", confidence=0.0,
                        new_knowledge=[])
    if ("action" not in decision or "rationale" not in decision
            or "confidence" not in decision):
        return Decision(action="stop", target=None, value=None,
                        rationale="invalid decision: missing required field",
                        confidence=0.0, new_knowledge=[])
    if decision.get("action") not in _ACTIONS:
        return Decision(action="stop", target=None, value=None,
                        rationale="invalid action", confidence=0.0,
                        new_knowledge=[])
    return Decision(
        action=decision["action"],
        target=decision.get("target"),
        value=decision.get("value"),
        rationale=decision["rationale"],
        confidence=decision["confidence"],
        new_knowledge=decision.get("new_knowledge") or [],
    )


# ---------------------------------------------------------------------------
# Act stage: scope gate, timing jitter, wander tracking, rate/cooldown.
#
# Every action the hunter decides to take is funneled through `_act`, which
# enforces three deterministic safety layers before any backend call:
#   1. scope gate — a navigate/submit whose target resolves off-scope is
#      refused outright, never touching the backend (fail-closed: a gate
#      that raises is treated as a refusal, never as an accidental allow).
#   2. timing jitter — `_act` calls `jitter_fn()` to get a human-plausible
#      delay in seconds, then itself does `time.sleep(...)` on it before
#      dispatching, so every executed action actually pauses first instead
#      of looking machine-paced. `jitter_fn` (e.g. `default_jitter`) is a
#      pure function returning seconds; it never sleeps itself — `_act` is
#      the single place that owns the real `time.sleep` call.
#   3. rate tracker — a per-endpoint hit counter (K_HAMMER hits per
#      T_HAMMER-second window) refuses to hammer the same normalized
#      endpoint, independent of scope.
#
# "wait"/"stop" are deliberate no-ops: no backend call, acted=False, and
# blocked_reason=None (None means "nothing to do", distinct from an actual
# refusal, which always names a reason string).
# ---------------------------------------------------------------------------

K_HAMMER = 3
T_HAMMER = 300.0

_NAVIGATE_LIKE = ("navigate", "submit")
_NOOP_ACTIONS = ("wait", "stop")


def default_jitter() -> float:
    """Returns a human-plausible pause length in seconds. Pure function —
    it does NOT sleep itself; `_act` is what calls `time.sleep()` on the
    value this returns. Conservative starting distribution: usually a short
    2-6s beat, with roughly a 1-in-6 chance of a longer 20-45s "reading
    pause"."""
    if random.randint(1, 6) == 1:
        return random.uniform(20, 45)
    return random.uniform(2, 6)


@dataclass
class RateTracker:
    """In-memory per-endpoint hit counter. Not thread-safe, not persisted —
    one instance per hunt session, by design (SP per Global Constraints)."""
    k: int = K_HAMMER
    window_s: float = T_HAMMER
    now_fn: callable = field(default=time.monotonic)
    _hits: dict = field(default_factory=dict)

    def _prune(self, key: tuple) -> list:
        now = self.now_fn()
        remaining = [t for t in self._hits.get(key, []) if now - t < self.window_s]
        self._hits[key] = remaining
        return remaining

    def allow(self, key: tuple) -> bool:
        return len(self._prune(key)) < self.k

    def record(self, key: tuple) -> None:
        self._prune(key)
        self._hits.setdefault(key, []).append(self.now_fn())


def _rate_key(action: str, target: str | None) -> tuple:
    return (action, normalize_path(target) if target else "")


def _act(decision: Decision, backend, *, scope_gate, jitter_fn, rate_tracker,
         wander_state: dict) -> dict:
    # `wander_state` is an accepted-but-unused forward-compat hook: a later
    # task wires wander/exploration tracking through it. It is intentionally
    # inert here, not a silently dropped parameter.
    action = decision.action
    target = decision.target

    if action in _NOOP_ACTIONS:
        return {"acted": False, "blocked_reason": None, "result": None}

    if action in _NAVIGATE_LIKE and target:
        try:
            allowed = scope_gate.allows(target)
        except Exception:
            allowed = False
        if not allowed:
            return {"acted": False, "blocked_reason": "out-of-scope", "result": None}

    key = _rate_key(action, target)
    if not rate_tracker.allow(key):
        return {"acted": False, "blocked_reason": "rate-limited", "result": None}

    time.sleep(jitter_fn())

    try:
        if action == "navigate":
            result = backend.navigate(target)
        elif action == "click":
            result = backend.click(target)
        elif action == "type":
            result = backend.fill(target, decision.value)
        elif action == "submit":
            result = backend.click(target)
        else:
            return {"acted": False, "blocked_reason": f"unknown action: {action}",
                    "result": None}
    except Exception as exc:
        return {"acted": False, "blocked_reason": f"backend error: {exc}",
                "result": None}

    rate_tracker.record(key)
    return {"acted": True, "blocked_reason": None, "result": result}
