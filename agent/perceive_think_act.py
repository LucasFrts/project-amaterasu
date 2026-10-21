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

from dataclasses import dataclass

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
