"""Desktop alerts for blockers that need a human, and for confirmed findings.

Trigger bar is deliberately high: only `human_needed` with severity 'critical' and
confirmed `finding` events reach the desktop. Everything else is TUI-only (see
tui/app.py). `Notifier` is a Protocol so a macOS/Windows backend is a drop-in later;
only the Linux `notify-send` backend ships now."""
from __future__ import annotations

import subprocess
from typing import Callable, Optional, Protocol


class Notifier(Protocol):
    def send(self, title: str, body: str, *, urgency: str) -> None: ...


def _default_runner(argv: list[str]) -> None:  # pragma: no cover - real subprocess
    subprocess.run(argv, check=False)


class LinuxNotifier:
    """Shells out to `notify-send`. Never raises: a missing binary or a failing
    notification daemon must not take the orchestrator run down with it."""

    def __init__(self, runner_fn: Optional[Callable[[list[str]], object]] = None):
        self._runner_fn = runner_fn or _default_runner

    def send(self, title: str, body: str, *, urgency: str = "normal") -> None:
        argv = ["notify-send", "-u", urgency, title, body]
        try:
            self._runner_fn(argv)
        except Exception:
            pass


class NullNotifier:
    def send(self, title: str, body: str, *, urgency: str = "normal") -> None:
        return None


def should_desktop_notify(event_type: str, detail: dict) -> bool:
    if event_type == "human_needed":
        return (detail or {}).get("severity") == "critical"
    if event_type == "finding":
        # `orchestrator.py` emits `finding` for BOTH a validate-confirmed
        # finding (`confirmed: True`) and an unconfirmed hunt-phase candidate
        # (`confirmed: False`). Only the former is worth interrupting for.
        return bool((detail or {}).get("confirmed"))
    return False


def format_alert(event_type: str, host: str | None, detail: dict) -> tuple[str, str]:
    detail = detail or {}
    where = host or "(no host)"
    if event_type == "human_needed":
        return ("amaterasu: human needed",
                f"{where}: {detail.get('reason', '')} — {detail.get('action', '')}")
    if event_type == "finding":
        return ("amaterasu: confirmed finding",
                f"{where}: {detail.get('vuln_class', '?')} ({detail.get('severity', 'unknown')})")
    return (f"amaterasu: {event_type}", f"{where}: {detail.get('reason', '') or event_type}")
