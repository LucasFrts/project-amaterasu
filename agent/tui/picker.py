"""No-arg TUI launcher: a target picker over `config.TARGETS_DIR`.

Each row summarises one target from its own state.json and events.jsonl: phase,
subdomain count with a live/tier breakdown, finding count, last activity. Pure
scan/format/argv helpers sit at module level so they are unit-tested without a
Textual runtime; TargetPickerApp is the thin interactive shell over them."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.widgets import DataTable, Footer, Header, Static

from amaterasu.agent import config, telemetry

_COLUMNS = ("apex", "mode", "phase", "subdomains", "findings", "last activity")

# Apex name fragments that mark a target as a local sandbox/benchmark (no real
# egress cover needed — it's not a live program). Substring match, case-insensitive.
SANDBOX_APEX_MARKERS = ("juiceshop", "juice-shop", "localhost", "127.0.0.1")


def is_sandbox_apex(apex: str) -> bool:
    name = apex.lower()
    return any(marker in name for marker in SANDBOX_APEX_MARKERS)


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
        total, live, tiers = _subdomain_stats(state.get("subdomains") or [])
        events = telemetry.parse_events(d / "events.jsonl")
        rows.append({
            "apex": apex,
            "phase": str(state.get("phase") or "?"),
            "subdomain_count": total,
            "live_count": live,
            "tier_counts": tiers,
            "finding_count": sum(1 for e in events if e.get("type") == "finding"),
            "last_activity": str(events[-1].get("ts") or "") if events else "",
        })
    return rows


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


def launch_argv_for(apex: str) -> list[str]:
    """The orchestrator invocation for a target (scope = its own target dir, which
    carries program.txt). Sandbox apexes (SANDBOX_APEX_MARKERS) launch with
    --egress off: a local benchmark target has no real-world IP cover to protect."""
    argv = ["python3", "-m", "amaterasu.agent.orchestrator", apex,
            "--scope", str(config.TARGETS_DIR / apex)]
    if is_sandbox_apex(apex):
        argv += ["--egress", "off"]
    return argv


class TargetPickerApp(App):
    """Pick a target; the chosen apex lands in `selected_apex` (None on cancel)."""

    BINDINGS = [("q", "cancel", "Quit"), ("escape", "cancel", "Quit")]

    CSS = """
    #picker-empty { padding: 1 2; color: $warning; }
    #picker-empty.hidden { display: none; }
    """

    selected_apex: str | None = None

    def __init__(self, *, targets_dir: Path | None = None) -> None:
        super().__init__()
        self.targets_dir = Path(targets_dir) if targets_dir else config.TARGETS_DIR
        self._rows: list[str] = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield DataTable(id="targets", cursor_type="row")
        yield Static("no targets yet: run an orchestrator session to create one",
                     id="picker-empty", classes="hidden")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#targets", DataTable)
        table.add_columns(*_COLUMNS)
        scanned = scan_targets(self.targets_dir)
        self._rows = [r["apex"] for r in scanned]
        for r in scanned:
            table.add_row(*format_row(r))
        self.query_one("#picker-empty", Static).set_class(bool(scanned), "hidden")
        table.focus()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if 0 <= event.cursor_row < len(self._rows):
            self.selected_apex = self._rows[event.cursor_row]
            self.exit()

    def action_cancel(self) -> None:
        self.selected_apex = None
        self.exit()
