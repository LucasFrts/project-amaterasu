"""The Home screen's launcher: builds a `LaunchPlan` for every operator-chosen
action (full hunt, a phase subset, or a single catalog tool) and nothing else.

Every `plan_*` function always returns a `LaunchPlan`, never raises on bad
operator input, and refuses (empty `argv`) rather than hand back anything a
caller could spawn by mistake. `is_launchable(plan)` is the single predicate a
caller needs to consult before spawning `plan.argv`.

Fail-closed, same spirit as `agent/scope_gate.py`: a target with no readable
`program.txt` is refused, not assumed in-scope. `--egress off` is only ever
emitted for a sandbox TARGET -- the apex name AND program.txt's own declared
scope must BOTH read as sandbox (`picker.is_sandbox_target`, F16/F5 of the
Stage 5 correction round: deciding this from the directory name alone let a
folder merely NAMED like the sandbox allowlist through to bare-IP egress even
when its program.txt listed a real routable host); for a live target, or a
disagreement between name and scope, it is a refusal, never a
silently-dropped flag.

This module's own preflight is NOT an egress-liveness check -- it decides
only whether `--egress off` is SAFE to request (the sandbox/off rule above).
It never calls `egress_guard`/`vpn_check`, and it cannot: whether the egress
mesh (`arsenal/docker/egress-up.sh`) is actually up, and the operator's real
IP is actually covered, is verified later, inside the orchestrator itself
(`orchestrator.py:1768`, which fails closed). The confirm card's egress
clause is worded to match ("verificado pelo orquestrador no início da run"),
not as a claim that this screen already proved the mesh is live.

`--scope` ALWAYS comes from the same `targets_dir` the fail-closed preflight
(`_apex_dir_and_refusal`) validated — threaded into `picker.launch_argv_for`
rather than that function re-deriving it from `config.TARGETS_DIR` on its own.
Validating one directory and spawning against another is exactly the
scope-divergence bug this module exists to prevent."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal, Sequence

from amaterasu.agent import config
from amaterasu.agent.fs_safe import exists_safe, is_dir_safe
from amaterasu.agent.tui import picker
from amaterasu.arsenal.registry import index_by_name, load_registry

# A conservative allowlist for any operator-supplied token (apex, tool name,
# target) that ends up as an argv element. No shell metacharacters, no spaces,
# no newlines, no leading '-' (which argparse would read as a flag), and never
# '..' (path traversal) even though '.' itself is allowed (real apexes are
# dotted hostnames). `/` and `:` are refused in this STRICT form -- a `/` lets
# the orchestrator's positional apex arg and the `--scope` path built from it
# disagree in spelling (a nested target dir, no real traversal since '..' is
# separately blocked and a leading '/' fails the anchor, but still two
# different strings naming "the same" apex); `:` has no legitimate apex/tool-
# name use either.
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# `target` (plan_tool's optional explicit scan target) legitimately needs `/`
# and `:` -- it can be a full URL (`https://acme.com:8443/path`), which an
# apex or a tool-catalog name never is. Same shell-metacharacter/traversal
# discipline as the strict form above, just without the `/`/`:` restriction.
_SAFE_URL_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")

# The only egress tiers the runner/orchestrator understand. Validated as an
# exact, case-sensitive member of this set — never normalized (lowercased/
# stripped) into one, so a near-miss like "OFF", " off", or "off " is a
# refusal, not a silent coercion into a tier the operator didn't ask for.
_VALID_EGRESS = frozenset({"proxy", "direct", "off"})

# The only `--burp` modes the orchestrator CLI accepts.
_VALID_BURP = frozenset({"auto", "require", "off"})

# `extra`'s allowlisted keys for plan_hunt/plan_phases. Anything outside this
# set is a refusal, never a silently-dropped flag (same discipline as egress).
_EXTRA_ALLOWED_KEYS = frozenset({"crawl", "max_hunts", "burp", "egress"})

# Tools CLAUDE.md's Safety section pins as human-run-only — a real write
# (file-upload, multipart) or a flood/fuzz (concurrent-burst race, high-volume
# fuzzing) or full arbitrary-exploit execution. Mirrors
# `agent/tests/test_exposed_tools_safety_invariant.py`'s HUMAN_RUN_ONLY_TOOLS;
# keep both in sync. That test pins these out of the autonomous EXPOSED
# allowlist; this module must label them on a human-facing confirm card too,
# independent of the catalog's own `requires_confirmation`/`safety` flags —
# CLAUDE.md is explicit that the catalog flag answers "does the runner need
# --confirm", not "is this safe to fire unsupervised", and conflating the two
# hides a writes/DoS hole the ROE forbids.
_HUMAN_RUN_ONLY_TOOLS = frozenset({
    "h1-race", "fuxploider", "multipart-mutator", "zero-day-fuzzer", "msfconsole",
})

# Catalog language that flags a tool as unsafe for unsupervised use (CLAUDE.md:
# "writes", "state change", "flood", or "DoS" language), scanned over the
# tool's own `what_for`/`avoid_when` text — a secondary, best-effort net for a
# tool not already in `_HUMAN_RUN_ONLY_TOOLS` whose catalog entry happens to
# say so anyway.
_DANGER_KEYWORDS = ("writes ", "write files", "state change", "flood", "irreversible")


def _is_safe_token(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if ".." in value:
        return False
    return bool(_SAFE_TOKEN_RE.match(value))


def _is_safe_url_token(value: str) -> bool:
    """The permissive sibling of `_is_safe_token`, for `plan_tool`'s
    explicit `target` ONLY -- never for an apex or a tool-catalog name,
    both of which must go through the strict form above."""
    if not isinstance(value, str) or not value:
        return False
    if ".." in value:
        return False
    return bool(_SAFE_URL_TOKEN_RE.match(value))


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
    if not is_dir_safe(apex_dir):
        return None, f"no target directory for '{apex}' (looked in {apex_dir})"
    if not exists_safe(apex_dir / "program.txt"):
        return None, f"'{apex}' has no program.txt — scope is unknown, refusing (fail-closed)"
    return apex_dir, None


def _egress_refusal(apex: str, apex_dir: Path, egress: str | None) -> str | None:
    """`--egress off` is only ever safe for a sandbox TARGET -- the apex name
    AND program.txt's own declared scope must BOTH read as sandbox
    (`picker.is_sandbox_target`). F16/F5 (Stage 5 correction round): deciding
    this from the directory name alone let a folder named exactly like the
    sandbox allowlist (whose program.txt lists a real routable host) through
    to bare-IP egress. For a live target (by name, by scope, or a
    disagreement between the two) this is a refusal naming the egress layer,
    never a silently-dropped flag."""
    if egress == "off" and not picker.is_sandbox_target(apex, apex_dir):
        return (f"'{apex}' is a live target — refusing --egress off; "
                "the egress layer is the only IP cover a live hunt has")
    return None


def _valid_egress_or_refusal(egress) -> tuple[str | None, str | None]:
    """Strict membership check — never normalized into a valid tier. Returns
    (egress, None) when `egress` is None or an exact, case-sensitive member of
    `_VALID_EGRESS`; otherwise (None, refusal-text). A non-str `egress` (an
    int, a list, ...) is refused here rather than landing inside argv, where a
    spawn would raise instead of the plan refusing."""
    if egress is None:
        return None, None
    if not isinstance(egress, str) or egress not in _VALID_EGRESS:
        return None, (f"{egress!r} is not a usable egress mode "
                       f"(expected one of {sorted(_VALID_EGRESS)})")
    return egress, None


def _extra_opts(apex: str, apex_dir: Path,
                 extra: dict | None) -> tuple[str | None, str | None, list[str]]:
    """Validate operator-chosen `extra` options for plan_hunt/plan_phases.
    Returns (refusal, egress_override, trailing_flags). An unsupported key, or
    a malformed value for a supported one, is a named refusal — `extra` is
    never silently dropped (CLAUDE.md-style fail-closed discipline, same as
    the egress rule above)."""
    if not extra:
        return None, None, []
    if not isinstance(extra, dict):
        return "'extra' must be a dict of options", None, []
    unknown = sorted(str(k) for k in extra if k not in _EXTRA_ALLOWED_KEYS)
    if unknown:
        return (f"unsupported option(s): {', '.join(unknown)} "
                f"(expected a subset of {sorted(_EXTRA_ALLOWED_KEYS)})"), None, []

    egress_override = None
    if "egress" in extra:
        egress, egress_err = _valid_egress_or_refusal(extra["egress"])
        if egress_err:
            return egress_err, None, []
        refusal = _egress_refusal(apex, apex_dir, egress)
        if refusal:
            return refusal, None, []
        egress_override = egress

    flags: list[str] = []
    if "burp" in extra:
        burp = extra["burp"]
        if not isinstance(burp, str) or burp not in _VALID_BURP:
            return (f"{burp!r} is not a usable --burp mode "
                    f"(expected one of {sorted(_VALID_BURP)})", None, [])
        flags += ["--burp", burp]
    if "crawl" in extra:
        if extra["crawl"] is not True:
            return "'crawl' only supports True (there is no flag for 'off')", None, []
        flags.append("--crawl")
    if "max_hunts" in extra:
        max_hunts = extra["max_hunts"]
        if isinstance(max_hunts, bool) or not isinstance(max_hunts, int) or max_hunts <= 0:
            return f"{max_hunts!r} is not a usable max_hunts value (a positive int)", None, []
        flags += ["--max-hunts", str(max_hunts)]
    return None, egress_override, flags


def _egress_clause(apex: str, apex_dir: Path, egress_override: str | None) -> str:
    """The egress tier actually in effect for a summary line — named
    explicitly so the confirm card never hides the one decision that governs
    IP cover (proxy vs direct vs bare)."""
    if egress_override is not None:
        return egress_override
    return ("off (sandbox)" if picker.is_sandbox_target(apex, apex_dir)
            else "egress proxy (verificado pelo orquestrador no início da run)")


def selectable_phases() -> tuple[str, ...]:
    return tuple(config.PHASES)


def _running_refusal(apex: str) -> str:
    return (f"'{apex}' already has a run in progress — refusing a second "
            "concurrent orchestrator/tool against the same apex "
            "(doubled attack traffic, interleaved state.json/events.jsonl)")


def plan_hunt(apex: str, *, targets_dir, extra: dict | None = None,
               is_running: bool = False) -> LaunchPlan:
    apex_dir, refusal = _apex_dir_and_refusal(apex, targets_dir)
    if refusal:
        return _refused("hunt", refusal)
    if is_running:
        return _refused("hunt", _running_refusal(apex))
    extra_refusal, egress_override, extra_flags = _extra_opts(apex, apex_dir, extra)
    if extra_refusal:
        return _refused("hunt", extra_refusal)
    # --scope comes from the SAME targets_dir just validated above, threaded
    # through rather than picker re-deriving it from config.TARGETS_DIR.
    argv = tuple(picker.launch_argv_for(apex, targets_dir=targets_dir, egress=egress_override))
    argv += tuple(extra_flags)
    summary = f"full hunt on {apex} — scope {apex_dir} — egress {_egress_clause(apex, apex_dir, egress_override)}"
    return LaunchPlan(kind="hunt", argv=argv, summary=summary)


def plan_phases(apex: str, phases: Sequence[str], *, targets_dir,
                 extra: dict | None = None, is_running: bool = False) -> LaunchPlan:
    apex_dir, refusal = _apex_dir_and_refusal(apex, targets_dir)
    if refusal:
        return _refused("phases", refusal)
    if is_running:
        return _refused("phases", _running_refusal(apex))
    # Refuse a non-sequence (a bare str would otherwise iterate character by
    # character, and a dict would iterate its keys) before anything else —
    # "nothing raises on operator input" means a malformed shape refuses, it
    # never reaches `', '.join(...)` or a membership test that could explode.
    if isinstance(phases, str) or not isinstance(phases, (list, tuple, set, frozenset)):
        return _refused("phases", f"phases must be a list of phase names, "
                                   f"got {type(phases).__name__}")
    if not phases:
        return _refused("phases", "no phases selected")
    non_str = [p for p in phases if not isinstance(p, str)]
    if non_str:
        shown = ", ".join(repr(p) for p in non_str[:5])
        return _refused("phases", f"phase list contains non-string entries: {shown}")
    extra_refusal, egress_override, extra_flags = _extra_opts(apex, apex_dir, extra)
    if extra_refusal:
        return _refused("phases", extra_refusal)
    unknown = sorted(p for p in phases if p not in config.PHASES)
    if unknown:
        return _refused("phases", f"unknown phase(s): {', '.join(unknown)}")
    requested = set(phases)
    canonical = [p for p in config.PHASES if p in requested]
    argv = tuple(picker.launch_argv_for(apex, targets_dir=targets_dir, egress=egress_override))
    argv += ("--phases", ",".join(canonical)) + tuple(extra_flags)
    summary = (f"{','.join(canonical)} on {apex} — scope {apex_dir} — "
               f"egress {_egress_clause(apex, apex_dir, egress_override)}")
    return LaunchPlan(kind="phases", argv=argv, summary=summary)


def _needs_confirm_and_warning(row: dict) -> tuple[bool, str | None]:
    """The single predicate BOTH `launchable_tools` and `plan_tool` use to
    decide confirm-gating and the confirm card's warning text. Never trusts
    only `requires_confirmation`/`safety == "exploit"` — CLAUDE.md's Safety
    section: that catalog flag answers "does the runner need --confirm", not
    "is this safe to let an autonomous agent (or an operator clicking through
    a card) fire unsupervised", and conflating the two hides a writes/DoS hole.
    A tool in `_HUMAN_RUN_ONLY_TOOLS`, or whose own `what_for`/`avoid_when`
    text uses CLAUDE.md's danger language, is flagged regardless of what its
    `requires_confirmation`/`safety` fields say."""
    name = str(row.get("name") or "")
    safety = row.get("safety")
    text = f"{row.get('what_for') or ''} {row.get('avoid_when') or ''}".lower()
    danger_text = any(kw in text for kw in _DANGER_KEYWORDS)
    needs_confirm = (bool(row.get("requires_confirmation"))
                      or safety == "exploit"
                      or name in _HUMAN_RUN_ONLY_TOOLS
                      or danger_text)
    if not needs_confirm:
        return False, None
    what_for = str(row.get("what_for") or "").strip()
    avoid_when = str(row.get("avoid_when") or "").strip()
    human_only = " — HUMAN-RUN ONLY" if name in _HUMAN_RUN_ONLY_TOOLS else ""
    pieces = [p for p in (f"({safety})" if safety else None, what_for, avoid_when) if p]
    body = " — ".join(pieces) if pieces else "requires confirmation"
    return True, f"{name}{human_only}: {body}"


def launchable_tools(registry_fn: Callable[[], list[dict]] | None = None) -> list[dict]:
    """Catalog rows annotated with `safety` and whether they need `--confirm`.
    Catalog-only tools (never exposed to the autonomous hunt loop, per
    CLAUDE.md's EXPOSED-allowlist note) are included and labelled, never
    hidden and never auto-confirmed."""
    tools = (registry_fn or (lambda: load_registry()))()
    rows = []
    for t in tools:
        needs_confirm, _ = _needs_confirm_and_warning(t)
        rows.append({**t, "needs_confirm": needs_confirm})
    return rows


def plan_tool(tool: str, *, apex: str, target: str | None, targets_dir,
              registry_fn: Callable[[], list[dict]] | None = None,
              egress: str | None = None, confirm: bool = False,
              is_running: bool = False) -> LaunchPlan:
    apex_dir, refusal = _apex_dir_and_refusal(apex, targets_dir)
    if refusal:
        return _refused("tool", refusal)
    if is_running:
        return _refused("tool", _running_refusal(apex))

    if not _is_safe_token(tool):
        return _refused("tool", f"'{tool}' is not a usable tool name (unsafe characters)")

    tools = (registry_fn or (lambda: load_registry()))()
    by_name = index_by_name(tools)
    row = by_name.get(tool)
    if row is None:
        return _refused("tool", f"'{tool}' is not in the tool catalog")

    if target is not None and not _is_safe_url_token(target):
        return _refused("tool", f"'{target}' is not a usable target (unsafe characters)")

    egress, egress_err = _valid_egress_or_refusal(egress)
    if egress_err:
        return _refused("tool", egress_err)
    if egress is None:
        # Default to a RUNNABLE tier rather than emitting no flag at all: the
        # runner (arsenal/runner.py:resolve_egress) back-compat-defaults a
        # missing --egress to 'off' and then refuses a non-loopback target
        # outright ("would leak the BARE real IP") — so "no flag" was a
        # silent no-op for every live apex. A sandbox TARGET (name AND
        # program.txt's own declared scope both read as sandbox --
        # `is_sandbox_target`, F16/F5) still defaults to off (no real IP to
        # protect); a live apex, or a disagreement between name and scope,
        # defaults to proxy.
        egress = "off" if picker.is_sandbox_target(apex, apex_dir) else "proxy"

    egress_refusal = _egress_refusal(apex, apex_dir, egress)
    if egress_refusal:
        return _refused("tool", egress_refusal)

    needs_confirm_flag, warning = _needs_confirm_and_warning(row)

    argv = ["python3", "-m", "amaterasu.arsenal.runner", "run", tool,
            "--target", target or apex,
            "--scope", str(apex_dir),
            "--egress", egress]
    if needs_confirm_flag and confirm:
        argv.append("--confirm")

    warnings: tuple[str, ...] = (warning,) if warning else ()

    summary = (f"{tool} ({row.get('safety')}) against {target or apex} — "
               f"scope {apex_dir} — egress {egress}")
    return LaunchPlan(kind="tool", argv=tuple(argv), summary=summary,
                       warnings=warnings, needs_confirm_flag=needs_confirm_flag)
