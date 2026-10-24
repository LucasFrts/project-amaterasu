"""The Home screen's launcher: builds a `LaunchPlan` for every operator-chosen
action (full hunt, a phase subset, or a single catalog tool) and nothing else.

Every `plan_*` function always returns a `LaunchPlan`, never raises on bad
operator input, and refuses (empty `argv`) rather than hand back anything a
caller could spawn by mistake. `is_launchable(plan)` is the single predicate a
caller needs to consult before spawning `plan.argv`.

Fail-closed, same spirit as `agent/scope_gate.py`: a target with no readable
`program.txt` is refused, not assumed in-scope. The egress rule mirrors
`agent/config.py`'s "host has no VPN" invariant — `--egress off` is only ever
emitted for a sandbox apex (`picker.is_sandbox_apex`); for a live apex it is a
refusal, never a silently-dropped flag."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal, Sequence

from amaterasu.agent import config
from amaterasu.agent.tui import picker
from amaterasu.arsenal.registry import index_by_name, load_registry

# A conservative allowlist for any operator-supplied token (apex, tool name,
# target) that ends up as an argv element. No shell metacharacters, no spaces,
# no newlines, no leading '-' (which argparse would read as a flag), and never
# '..' (path traversal) even though '.' itself is allowed (real apexes are
# dotted hostnames).
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")


def _is_safe_token(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if ".." in value:
        return False
    return bool(_SAFE_TOKEN_RE.match(value))


@dataclass(frozen=True)
class LaunchPlan:
    """What the Home screen shows on a confirm card and, once confirmed, hands
    to `spawn_fn` verbatim. `argv` is a tuple so a caller cannot mutate a plan
    between confirm and spawn."""
    kind: Literal["hunt", "phases", "tool"]
    argv: tuple[str, ...]
    summary: str
    warnings: tuple[str, ...] = field(default_factory=tuple)
    refusal: str | None = None
    needs_confirm_flag: bool = False


def is_launchable(plan: LaunchPlan) -> bool:
    return plan.refusal is None


def _refused(kind: Literal["hunt", "phases", "tool"], reason: str) -> LaunchPlan:
    return LaunchPlan(kind=kind, argv=(), summary=reason, warnings=(), refusal=reason)


def _apex_dir_and_refusal(apex: str, targets_dir) -> tuple[Path | None, str | None]:
    """Fail-closed apex/scope check shared by every plan_* function. Returns
    (apex_dir, None) when launchable, or (None, refusal-text) otherwise."""
    if not _is_safe_token(apex):
        return None, f"'{apex}' is not a usable target name (unsafe characters)"
    apex_dir = Path(targets_dir) / apex
    if not apex_dir.is_dir():
        return None, f"no target directory for '{apex}' (looked in {apex_dir})"
    if not (apex_dir / "program.txt").exists():
        return None, f"'{apex}' has no program.txt — scope is unknown, refusing (fail-closed)"
    return apex_dir, None


def _egress_refusal(apex: str, egress: str | None) -> str | None:
    """`--egress off` is only ever safe for a sandbox apex (no real-world IP to
    protect). For a live apex it is a refusal naming the egress layer, never a
    silently-dropped flag."""
    if egress == "off" and not picker.is_sandbox_apex(apex):
        return (f"'{apex}' is a live target — refusing --egress off; "
                "the egress layer is the only IP cover a live hunt has")
    return None


def selectable_phases() -> tuple[str, ...]:
    return tuple(config.PHASES)


def plan_hunt(apex: str, *, targets_dir, extra: dict | None = None) -> LaunchPlan:
    apex_dir, refusal = _apex_dir_and_refusal(apex, targets_dir)
    if refusal:
        return _refused("hunt", refusal)
    # No second source of truth for the base invocation: picker.launch_argv_for
    # already carries the sandbox --egress off rule.
    argv = tuple(picker.launch_argv_for(apex))
    summary = f"full hunt on {apex} — scope {apex_dir}"
    if "--egress" in argv:
        summary += " (--egress off, sandbox)"
    return LaunchPlan(kind="hunt", argv=argv, summary=summary)


def plan_phases(apex: str, phases: Sequence[str], *, targets_dir,
                 extra: dict | None = None) -> LaunchPlan:
    apex_dir, refusal = _apex_dir_and_refusal(apex, targets_dir)
    if refusal:
        return _refused("phases", refusal)
    if not phases:
        return _refused("phases", "no phases selected")
    unknown = [p for p in phases if p not in config.PHASES]
    if unknown:
        return _refused("phases", f"unknown phase(s): {', '.join(unknown)}")
    requested = set(phases)
    canonical = [p for p in config.PHASES if p in requested]
    argv = tuple(picker.launch_argv_for(apex)) + ("--phases", ",".join(canonical))
    summary = f"{','.join(canonical)} on {apex} — scope {apex_dir}"
    return LaunchPlan(kind="phases", argv=argv, summary=summary)


def launchable_tools(registry_fn: Callable[[], list[dict]] | None = None) -> list[dict]:
    """Catalog rows annotated with `safety` and whether they need `--confirm`.
    Catalog-only tools (never exposed to the autonomous hunt loop, per
    CLAUDE.md's EXPOSED-allowlist note) are included and labelled, never
    hidden and never auto-confirmed."""
    tools = (registry_fn or (lambda: load_registry()))()
    rows = []
    for t in tools:
        needs_confirm = bool(t.get("requires_confirmation")) or t.get("safety") == "exploit"
        rows.append({**t, "needs_confirm": needs_confirm})
    return rows


def plan_tool(tool: str, *, apex: str, target: str | None, targets_dir,
              registry_fn: Callable[[], list[dict]] | None = None,
              egress: str | None = None, confirm: bool = False) -> LaunchPlan:
    apex_dir, refusal = _apex_dir_and_refusal(apex, targets_dir)
    if refusal:
        return _refused("tool", refusal)

    if not _is_safe_token(tool):
        return _refused("tool", f"'{tool}' is not a usable tool name (unsafe characters)")

    tools = (registry_fn or (lambda: load_registry()))()
    by_name = index_by_name(tools)
    row = by_name.get(tool)
    if row is None:
        return _refused("tool", f"'{tool}' is not in the tool catalog")

    if target is not None and not _is_safe_token(target):
        return _refused("tool", f"'{target}' is not a usable target (unsafe characters)")

    egress_refusal = _egress_refusal(apex, egress)
    if egress_refusal:
        return _refused("tool", egress_refusal)

    needs_confirm_flag = bool(row.get("requires_confirmation")) or row.get("safety") == "exploit"

    argv = ["python3", "-m", "amaterasu.arsenal.runner", "run", tool,
            "--target", target or apex,
            "--scope", str(apex_dir)]
    if egress is not None:
        argv += ["--egress", egress]
    if needs_confirm_flag and confirm:
        argv.append("--confirm")

    warnings: tuple[str, ...] = ()
    if needs_confirm_flag:
        what_for = str(row.get("what_for") or "").strip()
        warnings = (f"{tool} ({row.get('safety')}): {what_for}" if what_for
                     else f"{tool} requires confirmation ({row.get('safety')})",)

    summary = f"{tool} against {target or apex} — scope {apex_dir}"
    return LaunchPlan(kind="tool", argv=tuple(argv), summary=summary,
                       warnings=warnings, needs_confirm_flag=needs_confirm_flag)
