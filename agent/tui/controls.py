"""Operator control wrappers for the cockpit TUI. Thin pass-throughs over the
existing copilot_control / directives modules -- no new control protocol."""
from __future__ import annotations

from amaterasu.agent import copilot_control, directives


def pause(apex_dir) -> None:
    copilot_control.set_holder(apex_dir, "operator")


def resume(apex_dir) -> None:
    copilot_control.set_holder(apex_dir, "agent")


def is_paused(apex_dir) -> bool:
    return copilot_control.operator_paused(apex_dir)


def send_direction(apex_dir, *, seed_host: str, vuln_class: str | None = None,
                    hint: str | None = None) -> dict:
    return directives.append_directive(apex_dir, {
        "seed_host": seed_host,
        "vuln_class": vuln_class,
        "hint": hint,
        "source_node": "tui",
    })
