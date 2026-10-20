"""Plain-language thinking-line composer for the cockpit TUI.

Pure, deterministic string assembly over the live event stream — no I/O, no
LLM. Picks the most recent event of a handled type and renders a short
`now: ...` banner line; falls back to `phase: <phase>` (or `"idle"`) when no
handled event is present.
"""
from __future__ import annotations

_HANDLED_TYPES = {
    "reasoning",
    "tool_run",
    "consult",
    "hypothesis",
    "pivot",
    "host_abandoned",
}


def _render_reasoning(event: dict) -> str:
    detail = event.get("detail") or {}
    summary = detail.get("summary", "thinking")
    line = f"now: {summary}"
    confidence = detail.get("confidence")
    if confidence is not None:
        line += f" (conf {confidence})"
    next_action = detail.get("next_action")
    if next_action:
        line += f" (next: {next_action})"
    return line


def _render_tool_run(event: dict) -> str:
    detail = event.get("detail") or {}
    tool = detail.get("tool", "a tool")
    target = detail.get("target") or event.get("host") or "?"
    return f"now: running {tool} on {target}"


def _render_consult(event: dict) -> str:
    detail = event.get("detail") or {}
    reason = detail.get("reason", "consulting")
    vuln_class = detail.get("vuln_class")
    line = f"now: consulting senior ({reason})"
    if vuln_class:
        line += f" (next: {vuln_class})"
    return line


def _render_hypothesis(event: dict) -> str:
    detail = event.get("detail") or {}
    summary = detail.get("summary") or detail.get("vuln_class") or "a hypothesis"
    line = f"now: testing hypothesis - {summary}"
    vuln_class = detail.get("vuln_class")
    if vuln_class:
        line += f" (next: {vuln_class})"
    return line


def _render_pivot(event: dict) -> str:
    detail = event.get("detail") or {}
    reason = detail.get("reason", "pivoting")
    to = detail.get("to")
    line = f"now: pivoting ({reason})"
    if to:
        line += f" (next: {to})"
    return line


def _render_host_abandoned(event: dict) -> str:
    detail = event.get("detail") or {}
    host = event.get("host") or "host"
    reason = detail.get("reason", "no signal")
    return f"now: abandoning {host} ({reason})"


_RENDERERS = {
    "reasoning": _render_reasoning,
    "tool_run": _render_tool_run,
    "consult": _render_consult,
    "hypothesis": _render_hypothesis,
    "pivot": _render_pivot,
    "host_abandoned": _render_host_abandoned,
}


def compose_thinking(
    events: list[dict],
    *,
    phase: str | None = None,
    host: str | None = None,
) -> str:
    """Compose a single-line "what the agent is doing" banner.

    Events are chronological (oldest first); iterates newest-first and
    renders the single most recent event of a handled type. Falls back to
    `phase: <phase>` (or `"idle"` with no phase) when no handled event
    exists in `events`.
    """
    for event in reversed(events):
        event_type = event.get("type")
        if event_type in _HANDLED_TYPES:
            return _RENDERERS[event_type](event)

    if phase:
        return f"phase: {phase}"
    return "idle"
