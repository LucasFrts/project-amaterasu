"""Pure scan/format/argv helpers for the Home screen (`agent/tui/home/screen.py`).

Each row summarises one target from its own state.json and events.jsonl: phase,
subdomain count with a live/tier breakdown, finding count, last activity. These
are module-level pure functions, unit-tested without a Textual runtime; the
Home screen's `HomeApp` (`agent/tui/home/screen.py`) is the interactive shell
that consumes them -- the no-arg `TargetPickerApp` this module used to also
hold was retired in favor of Home (Task 5,
`docs/superpowers/plans/2026-10-24-tui-home-screen.md`)."""
from __future__ import annotations

import ipaddress
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from rich.text import Text

from amaterasu.agent import config, telemetry
from amaterasu.agent.fs_safe import exists_safe, is_dir_safe
from amaterasu.agent.tui.home import brief as home_brief

_COLUMNS = ("apex", "mode", "phase", "subdomains", "findings", "last activity")

# Apex name markers for a local sandbox/benchmark (no real egress cover
# needed — it's not a live program). Task 8 survivor 4 (re-adjudicated, C6):
# an earlier dotted/dashed PREFIX rule here ("juiceshop." / "juice-shop-")
# read `juiceshop.acme.com` AND `juice-shop-staging.acme.com` -- live
# third-party FQDNs that merely START WITH a benchmark name -- as sandbox,
# silently handing them `--egress off` (BARE real IP, no host VPN). The fix
# is an ALLOWLIST, not a repaired prefix rule: a name is sandbox iff it is
# exactly one of the two benchmark names, or it resolves to a real loopback
# address (`ipaddress.*.is_loopback`, which also covers "::1" and the whole
# 127.0.0.0/8 block), or it is "localhost"/"*.localhost". Nothing here is
# matched as a PREFIX of anything else — a live apex that merely contains
# "localhost"/"127.0.0.1"/"juiceshop" as a sub-label or superstring of an
# unrelated domain (e.g. "api.localhost.acme.com", "127.0.0.1.nip.io",
# "juiceshop.acme.com") must read as live, never sandbox.
_SANDBOX_EXACT_NAMES = frozenset({"juiceshop", "juice-shop"})
_SANDBOX_LOCALHOST_SUFFIX = "localhost"

# Back-compat name some callers/tests may still reference.
SANDBOX_APEX_MARKERS = tuple(_SANDBOX_EXACT_NAMES) + (_SANDBOX_LOCALHOST_SUFFIX,)


def is_sandbox_apex(apex: str) -> bool:
    name = apex.lower().rstrip(".")
    if name in _SANDBOX_EXACT_NAMES:
        return True
    if name == _SANDBOX_LOCALHOST_SUFFIX or name.endswith("." + _SANDBOX_LOCALHOST_SUFFIX):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        # Not a valid IPv4/IPv6 literal at all (the overwhelmingly common
        # case: a real hostname) -- never partially parse a loopback prefix
        # out of a longer string like "127.0.0.1.nip.io".
        return False


def _read_state(state_path: Path) -> dict | None:
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _subdomain_stats(subdomains: list) -> tuple[int, int, dict]:
    """(total, live, tier->count) over well-formed subdomain entries only."""
    rows = [s for s in (subdomains or []) if isinstance(s, dict)]
    live = sum(1 for s in rows if s.get("live"))
    tiers = Counter(str(s.get("tier") or "untiered") for s in rows)
    return len(rows), live, dict(tiers)


def _row_from_readable_state(apex: str, d: Path, state: dict) -> dict:
    # An absent (or non-list) "subdomains" key means recon never wrote
    # one -- "no measurement taken" -- distinct from a present-but-empty
    # list, which IS a real measured zero. Collapsing both to (0, 0) via
    # `or []` fabricated a counted zero for a target nobody has scanned
    # yet; `subdomain_count`/`live_count` are `None` here so a consumer
    # (`brief.build_brief`'s `isinstance(total, int)` check) can tell
    # the two cases apart instead of rendering "0 hosts mapeados" for
    # both (see brief.py's own "sem medição de hosts" branch).
    subs = state.get("subdomains")
    if isinstance(subs, list):
        total, live, tiers = _subdomain_stats(subs)
    else:
        total, live, tiers = None, None, {}
    events = telemetry.parse_events(d / "events.jsonl")
    return {
        "apex": apex,
        "phase": str(state.get("phase") or "?"),
        "subdomain_count": total,
        "live_count": live,
        "tier_counts": tiers,
        "finding_count": sum(1 for e in events if e.get("type") == "finding"),
        "last_activity": str(events[-1].get("ts") or "") if events else "",
        # The spawn-time anchor for a RUNNING, event-less row -- carried
        # on the row itself so a bulk Home-screen caller that renders
        # straight from `scan_targets` (per brief.py's own docstring)
        # gets a real anchor for free, without having to remember a
        # separate `brief.spawn_anchor(apex_dir)` call per row. See
        # `brief.build_brief`'s `spawned_ts` handling.
        "spawn_anchor": home_brief.spawn_anchor(d),
    }


def _minimal_row(apex: str) -> dict:
    """The row shape for a target `scan_targets` cannot describe (no
    readable `state.json`) -- a never-run scaffold, or one whose
    `state.json` exists but is torn/corrupt right now. `finding_count` is
    `None` ("no measurement taken"), never a fabricated `0`: this function
    reads no state/events itself, so it must not claim one either (the
    SAME "absence is not a measured zero" rule `_row_from_readable_state`
    already follows for `subdomain_count`/`live_count`). `home.brief.
    brief_for_target` does its own real read of this apex's state once
    `HomeApp` calls it per row, and renders "nunca executado" vs "state.json
    ilegível" correctly either way -- this row only needs to exist so the
    apex is listed at all."""
    return {
        "apex": apex, "phase": "?", "subdomain_count": None, "live_count": None,
        "tier_counts": {}, "finding_count": None, "last_activity": "",
        "spawn_anchor": None,
    }


def scan_all(targets_dir: Path) -> tuple[list[dict], list[dict]]:
    """One disk pass partitioning every target dir under `targets_dir` by
    `state.json` readability: `(readable, not_readable)`. `scan_targets`/
    `scan_never_run` are thin views over this, so the no-double-list
    invariant between them is structural (the two predicates are
    complements of the SAME read) rather than two independently-written
    existence checks that can drift out of sync -- which they did: the old
    `scan_targets` gated on READABILITY while the old `scan_never_run`
    gated on PRESENCE, so a dir whose `state.json` exists but is torn/
    corrupt satisfied neither and was invisible to BOTH (Task 8 survivor 2,
    re-adjudicated per master-plan ruling C6).

    `not_readable` covers two real shapes, given the same minimal row
    (`_minimal_row` -- `home.brief.brief_for_target` tells them apart with
    its own real read, not this function): a never-run scaffold
    (`program.txt`/`00-scope.md` present, no `state.json` at all -- Finding
    7) and a torn `state.json` (exists, unreadable/corrupt right now -- it
    DID run, state is just unreadable on THIS read).

    Every `.exists()` check below is permission-safe (`fs_safe.exists_safe`)
    -- a root-owned target dir (routine: arsenal tools run as root inside
    the Kali container and write into the mounted scope dir) must degrade
    that ONE apex out of both lists, never crash the whole scan."""
    base = Path(targets_dir)
    if not is_dir_safe(base):
        return [], []
    readable: list[dict] = []
    not_readable: list[dict] = []
    for apex in sorted(p.name for p in base.iterdir() if p.is_dir()):
        d = base / apex
        state = _read_state(d / "state.json")
        if state is not None:
            readable.append(_row_from_readable_state(apex, d, state))
            continue
        if exists_safe(d / "state.json"):
            not_readable.append(_minimal_row(apex))  # torn -- ran before
            continue
        if exists_safe(d / "program.txt") or exists_safe(d / "00-scope.md"):
            not_readable.append(_minimal_row(apex))  # scaffolded, never run
    return readable, not_readable


def scan_targets(targets_dir: Path) -> list[dict]:
    """One row dict per target dir that has a readable state.json, sorted by apex.
    Empty dirs, dirs without state.json, and corrupt state.json are skipped."""
    return scan_all(targets_dir)[0]


def has_run_history(apex_dir: Path) -> bool:
    """True when `apex_dir` holds evidence of a current or prior run --
    `state.json` or `events.jsonl`, either one. This is the READ-ONLY attach
    decision (Task 5 fix round 2, Findings 1/2/4/6): "is there a run here to
    look at", which is a different question from the LAUNCH decision
    (`home.launch._apex_dir_and_refusal`'s `program.txt` fail-closed check,
    "is it safe to start a FRESH hunt here"). `program.txt` lives in the
    operator's `--scope` dir and is never written into `targets/<apex>/` by
    the orchestrator, so a finished real run routinely has `state.json`/
    `events.jsonl` with no `program.txt` sitting beside them -- gating
    attach on the launch-only file made every such run unreachable."""
    d = Path(apex_dir)
    return exists_safe(d / "state.json") or exists_safe(d / "events.jsonl")


def scan_never_run(targets_dir: Path) -> list[dict]:
    """One minimal row per target dir `scan_targets` cannot list -- a
    never-run scaffold (`program.txt`/`00-scope.md` present, no readable
    `state.json`) OR a torn `state.json` (exists, not parseable right now).
    See `scan_all`'s docstring for why the two are deliberately merged into
    one minimal row here rather than kept as two more lists."""
    return scan_all(targets_dir)[1]


def tool_log_path(argv: Sequence[str], *, ts: str | None = None) -> Path | None:
    """The evidence-log path for a `python3 -m amaterasu.arsenal.runner run
    <tool> ... --scope <dir> ...` argv (exactly what `home.launch.plan_tool`
    builds), or `None` for any other argv shape -- a `hunt`/`phases`
    orchestrator launch writes its own `events.jsonl` and needs no separate
    log. Derives the tool name and scope straight from argv, the SAME argv
    the confirm card showed and the operator confirmed, never a separate
    assumption about where a tool's scope lives (Finding 8: the detached
    tool child previously had no stdout/stderr capture and
    `arsenal/runner.py` persists nothing of its own, so a real finding's
    only evidence was whatever happened to still be on the operator's
    terminal when they looked). `ts` is injectable for a hermetic test;
    left `None`, a real UTC timestamp is used so concurrent tool runs on the
    same apex/tool don't overwrite each other's log."""
    argv = list(argv)
    if "amaterasu.arsenal.runner" not in argv or "run" not in argv:
        return None
    try:
        tool = argv[argv.index("run") + 1]
    except IndexError:
        return None
    try:
        scope = argv[argv.index("--scope") + 1]
    except (ValueError, IndexError):
        return None
    stamp = ts if ts is not None else datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path(scope) / "evidence" / f"tool-{tool}-{stamp}.log"


def _subdomain_cell(row: dict) -> str:
    total = int(row.get("subdomain_count") or 0)
    if not total:
        return "0"
    live = int(row.get("live_count") or 0)
    tiers = row.get("tier_counts") or {}
    tier_part = " ".join(f"{k}:{v}" for k, v in sorted(tiers.items()))
    return f"{total} ({live} live" + (f" · {tier_part}" if tier_part else "") + ")"


def _mode_cell(apex: str) -> Text:
    """A loud, impossible-to-miss badge — a text prefix on the apex column
    wasn't visible enough (operator feedback), so this is its own column with
    an inverted-color background instead of relying on color alone."""
    if is_sandbox_apex(apex):
        return Text(" SANDBOX ", style="bold white on red3")
    return Text("live", style="dim")


def format_row(row: dict) -> tuple:
    """Cells for DataTable.add_row, in _COLUMNS order. All plain strings
    except `mode`, which is a styled rich.text.Text badge."""
    apex = str(row.get("apex", ""))
    return (apex, _mode_cell(apex), str(row.get("phase", "?")), _subdomain_cell(row),
            str(row.get("finding_count", 0)), str(row.get("last_activity", "")))


def launch_argv_for(apex: str, *, targets_dir=None, egress: str | None = None) -> list[str]:
    """The orchestrator invocation for a target (scope = its own target dir, which
    carries program.txt). `targets_dir` is the SAME directory a caller already
    validated the apex/program.txt against (defaults to `config.TARGETS_DIR`,
    the module default) — this is the single source of truth for `--scope`, so
    a caller that validates one directory and this function that emits another
    is exactly the scope-divergence bug this keyword closes.

    `egress`, when given, overrides the default tier outright (used by a caller
    honoring an explicit operator choice). Left `None`, a sandbox apex
    (`is_sandbox_apex`) still gets `--egress off` (a local benchmark target has
    no real-world IP cover to protect) and a live apex gets no flag at all,
    inheriting the orchestrator CLI's own `--egress proxy` default."""
    base = Path(targets_dir) if targets_dir is not None else config.TARGETS_DIR
    argv = ["python3", "-m", "amaterasu.agent.orchestrator", apex,
            "--scope", str(base / apex)]
    eff_egress = egress if egress is not None else ("off" if is_sandbox_apex(apex) else None)
    if eff_egress is not None:
        argv += ["--egress", eff_egress]
    return argv
