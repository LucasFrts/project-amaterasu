"""Pure scan/format/argv helpers for the Home screen (`agent/tui/home/screen.py`).

Each row summarises one target from its own state.json and events.jsonl: phase,
subdomain count with a live/tier breakdown, finding count, last activity. These
are module-level pure functions, unit-tested without a Textual runtime; the
Home screen's `HomeApp` (`agent/tui/home/screen.py`) is the interactive shell
that consumes them -- the no-arg `TargetPickerApp` this module used to also
hold was retired in favor of Home (Task 5,
`docs/superpowers/plans/2026-10-24-tui-home-screen.md`)."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from rich.text import Text

from amaterasu.agent import config, telemetry
from amaterasu.agent.tui.home import brief as home_brief

_COLUMNS = ("apex", "mode", "phase", "subdomains", "findings", "last activity")

# Apex name markers for a local sandbox/benchmark (no real egress cover
# needed — it's not a live program). Anchored, not a bare substring match: a
# naive "marker in name" check previously flagged real live apexes that merely
# *contain* "localhost"/"127.0.0.1" as a sub-label of an unrelated domain
# (e.g. "api.localhost.acme.com", "LOCALHOST.corp.net", "my-localhost-tools.com",
# "127.0.0.1.nip.io") — which would silently hand them `--egress off` (BARE
# real IP) as though they were the sandbox benchmark itself.
#
# - juiceshop/juice-shop: these are deliberately-chosen benchmark app names, so
#   a leading-label match (the apex IS the marker, or starts with it followed
#   by "." or "-", e.g. "juice-shop.local") is intentional and low-risk.
# - localhost/127.0.0.1: these are real DNS/IP constructs that can legitimately
#   appear as a SUB-label of a live domain the operator does not control, so
#   they are matched only in the TLD/own-address position: the apex equals the
#   marker outright, or (for "localhost") ends with ".localhost" — never as a
#   prefix or a bare substring.
_SANDBOX_PREFIX_MARKERS = ("juiceshop", "juice-shop")
_SANDBOX_LOCALHOST_SUFFIX = "localhost"
_SANDBOX_LOOPBACK_EXACT = "127.0.0.1"

# Back-compat name some callers/tests may still reference.
SANDBOX_APEX_MARKERS = _SANDBOX_PREFIX_MARKERS + (_SANDBOX_LOCALHOST_SUFFIX, _SANDBOX_LOOPBACK_EXACT)


def is_sandbox_apex(apex: str) -> bool:
    name = apex.lower().rstrip(".")
    if name == _SANDBOX_LOOPBACK_EXACT:
        return True
    if name == _SANDBOX_LOCALHOST_SUFFIX or name.endswith("." + _SANDBOX_LOCALHOST_SUFFIX):
        return True
    for marker in _SANDBOX_PREFIX_MARKERS:
        if name == marker or name.startswith(marker + ".") or name.startswith(marker + "-"):
            return True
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


def scan_targets(targets_dir: Path) -> list[dict]:
    """One row dict per target dir that has a readable state.json, sorted by apex.
    Empty dirs, dirs without state.json, and corrupt state.json are skipped."""
    base = Path(targets_dir)
    if not base.is_dir():
        return []
    rows: list[dict] = []
    for apex in sorted(p.name for p in base.iterdir() if p.is_dir()):
        d = base / apex
        state = _read_state(d / "state.json")
        if state is None:
            continue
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
        rows.append({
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
        })
    return rows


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
    return (d / "state.json").exists() or (d / "events.jsonl").exists()


def scan_never_run(targets_dir: Path) -> list[dict]:
    """One minimal row per target dir that has NOT run yet (no `state.json`)
    but is scaffolded for one -- `program.txt` or `00-scope.md` present
    (`scripts/new-program.sh` writes these before any hunt starts). Each row
    carries only what `render_list_text`/`format_row` need to show it;
    `home.brief.brief_for_target` derives the rest once Home calls it per
    apex (its own `state is None` branch renders "nunca executado") -- this
    function reads no state/events itself, so a never-run row never claims a
    measurement it did not take (Finding 7: a scaffolded-but-never-run
    program was previously invisible to `scan_targets`, which lists only
    dirs with a readable `state.json`, so the first, highest-value hunt on a
    freshly scoped program had no row to select)."""
    base = Path(targets_dir)
    if not base.is_dir():
        return []
    rows: list[dict] = []
    for apex in sorted(p.name for p in base.iterdir() if p.is_dir()):
        d = base / apex
        if (d / "state.json").exists():
            continue  # scan_targets already covers this one
        if not ((d / "program.txt").exists() or (d / "00-scope.md").exists()):
            continue
        rows.append({
            "apex": apex,
            "phase": "?",
            "subdomain_count": None,
            "live_count": None,
            "tier_counts": {},
            "finding_count": 0,
            "last_activity": "",
            "spawn_anchor": None,
        })
    return rows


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
