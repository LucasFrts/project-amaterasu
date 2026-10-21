"""Live cockpit TUI for an amaterasu hunt run.

Attaches read-only (plus the existing pause/resume/direct controls — no new
state store) to a run's `targets/<apex>/` directory and tails its
`events.jsonl`. Pure rendering + the thin control wrappers in
`agent/tui/controls.py`; all event-shape decisions (health, phase, thinking
line) are delegated to the already-tested modules in `agent/telemetry.py`,
`agent/cost_report.py` and `agent/tui/{datasource,thinking}.py`.

See `agent/tui/README.md` for what each view shows and the keybindings.
"""
from __future__ import annotations

from collections import deque
from pathlib import Path

from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.reactive import reactive
from textual.widgets import (
    ContentSwitcher,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    ListItem,
    ListView,
    LoadingIndicator,
    Static,
)

from amaterasu.agent import config, cost_report, telemetry
from amaterasu.agent.notify import format_alert
from amaterasu.agent.tui import controls
from amaterasu.agent.tui.datasource import EventSource
from amaterasu.agent.tui.thinking import compose_thinking

# Bound how many events the cockpit keeps in memory — this is a live tail,
# not a historian; `h` (reset_full) re-reads from byte 0 if the operator
# wants the whole run, but the in-process ring still caps retention.
RING_CAPACITY = 2000

# Views, in the order the number keys select them.
VIEW_IDS = ("activity-view", "thinking-view", "findings-view", "hosts-view", "cost-view")
VIEW_KEYS = {"1": "activity-view", "2": "thinking-view", "3": "findings-view",
             "4": "hosts-view", "5": "cost-view"}

POLL_INTERVAL = 0.3  # seconds — within the 250-500ms band the brief asks for.


def _fmt_phase_strip(phases: list[str], current: str | None) -> str:
    """Render the phase strip, bracketing the current phase."""
    parts = []
    for p in phases:
        parts.append(f"[{p}]" if p == current else p)
    return "  ".join(parts) if parts else "(no phases)"


_BANNER_TYPES = ("human_needed", "finding")


def _alert_message_for(new_events: list[dict]) -> str | None:
    """Banner text for the most recent alert-worthy event in a poll batch, else None.
    Every human_needed shows a banner (critical or not); confirmed findings too.
    Routine events never do. Desktop paging is a separate, stricter gate (notify)."""
    message = None
    for ev in new_events:
        etype = ev.get("type")
        if etype not in _BANNER_TYPES:
            continue
        title, body = format_alert(etype, ev.get("host"), ev.get("detail") or {})
        message = f"{title}: {body}"
    return message


class CockpitApp(App):
    """Textual app attached to one live (or finished) hunt run."""

    CSS = """
    #status-row { height: 1; }
    #phase-strip { width: 1fr; }
    #spinner { width: 3; }
    #thinking-banner { height: 1; color: $accent; }
    #error-banner { height: 1; color: $error; }
    #error-banner.hidden { display: none; }
    #alert-banner { height: 1; color: $warning; }
    #alert-banner.hidden { display: none; }
    #direct-form { height: auto; border: round $accent; padding: 0 1; }
    #direct-form.hidden { display: none; }
    """

    BINDINGS = [
        Binding("1", "show_view('activity-view')", "Activity"),
        Binding("2", "show_view('thinking-view')", "Thinking"),
        Binding("3", "show_view('findings-view')", "Findings"),
        Binding("4", "show_view('hosts-view')", "Hosts"),
        Binding("5", "show_view('cost-view')", "Cost"),
        Binding("p", "pause_run", "Pause"),
        Binding("r", "resume_run", "Resume"),
        Binding("d", "toggle_direct_form", "Direct"),
        Binding("h", "toggle_history", "Full history"),
        Binding("escape", "close_direct_form", "Close form", show=False),
        Binding("q", "quit", "Quit"),
    ]

    current_phase: reactive[str | None] = reactive(None)
    health: reactive[str] = reactive("idle")

    def __init__(self, apex: str, *, targets_dir: Path | None = None) -> None:
        super().__init__()
        self.apex = apex
        self.apex_dir = Path(targets_dir) / apex if targets_dir else config.TARGETS_DIR / apex
        self.events_path = self.apex_dir / "events.jsonl"
        self.source = EventSource(self.events_path)
        self.events: deque[dict] = deque(maxlen=RING_CAPACITY)
        # Parallel list of result_ref strings for each row currently shown
        # in the Activity ListView, indexed the same way.
        self._activity_refs: list[str | None] = []
        # Whole-run records (parsed from the file, NOT the capped ring) for
        # Health / Hosts / Cost, so `h` and long runs stay accurate.
        self._full_records: list[dict] = []

    # -- layout ------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="status-row"):
            yield Static(_fmt_phase_strip(config.PHASES, None), id="phase-strip")
            yield LoadingIndicator(id="spinner")
        yield Static("idle", id="thinking-banner")
        yield Static("", id="error-banner", classes="hidden")
        yield Static("", id="alert-banner", classes="hidden")
        with Vertical(id="direct-form", classes="hidden"):
            yield Label("Direct the hunt (seed_host required)")
            yield Input(placeholder="seed_host (required)", id="direct-host", disabled=True)
            yield Input(placeholder="vuln_class (optional)", id="direct-vuln", disabled=True)
            yield Input(placeholder="hint (optional)", id="direct-hint", disabled=True)
        with ContentSwitcher(initial="activity-view", id="views"):
            yield ListView(id="activity-view")
            yield VerticalScroll(Static(id="thinking-body"), id="thinking-view")
            yield ListView(id="findings-view")
            yield DataTable(id="hosts-view")
            yield VerticalScroll(Static(id="cost-body"), id="cost-view")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#hosts-view", DataTable).add_columns("host", "phase", "health")
        self._poll()
        self.set_interval(POLL_INTERVAL, self._poll)
        # Keys 1-5/p/r/d/h/q must reach the app bindings, never a form field.
        self.query_one("#activity-view", ListView).focus()

    # -- polling / rendering -------------------------------------------------

    def _poll(self) -> None:
        new_events = self.source.poll()
        self.events.extend(new_events)
        records = list(self.events)
        if new_events or not self._full_records:
            self._full_records = telemetry.parse_events(self.events_path)
        full = self._full_records

        for ev in reversed(records):
            if ev.get("phase"):
                self.current_phase = ev["phase"]
                break

        self.health = telemetry.compute_health_from(full) if full else "idle"

        self.query_one("#phase-strip", Static).update(
            _fmt_phase_strip(config.PHASES, self.current_phase))
        spinner = self.query_one("#spinner", LoadingIndicator)
        spinner.display = self.health == "running"

        self.query_one("#thinking-banner", Static).update(
            compose_thinking(records, phase=self.current_phase))

        if new_events:
            alert = _alert_message_for(new_events)
            if alert:
                self._set_alert(alert)
            self._refresh_activity(records)
            self._refresh_thinking_view(records)
            self._refresh_findings(full)
            self._refresh_hosts(full)
            self._refresh_cost(full)

    def _refresh_activity(self, records: list[dict]) -> None:
        tool_runs = [e for e in records if e.get("type") == "tool_run"]
        view = self.query_one("#activity-view", ListView)
        view.clear()
        self._activity_refs = []
        for ev in tool_runs[-200:]:
            detail = ev.get("detail") or {}
            label = (f"{ev.get('host') or '?'} :: {detail.get('tool', '?')} "
                     f"-> {detail.get('target', '?')} (exit {detail.get('exit')})")
            view.append(ListItem(Label(label)))
            self._activity_refs.append(detail.get("result_ref"))

    def _refresh_thinking_view(self, records: list[dict]) -> None:
        reasoning = [e for e in records if e.get("type") == "reasoning"]
        lines = []
        for ev in reasoning[-100:]:
            detail = ev.get("detail") or {}
            lines.append(f"[{ev.get('ts', '?')}] {ev.get('host') or '-'}: "
                          f"{detail.get('summary', '')}")
        self.query_one("#thinking-body", Static).update(
            "\n".join(lines) if lines else "(no reasoning events yet)")

    def _refresh_findings(self, records: list[dict]) -> None:
        findings = [e for e in records if e.get("type") == "finding"]
        view = self.query_one("#findings-view", ListView)
        view.clear()
        for ev in findings[-200:]:
            detail = ev.get("detail") or {}
            label = (f"{ev.get('host') or '?'} :: "
                     f"{detail.get('vuln_class', detail.get('class', '?'))} - "
                     f"{detail.get('summary', detail.get('title', ''))}")
            view.append(ListItem(Label(label)))

    def _refresh_hosts(self, records: list[dict]) -> None:
        host_states = self.source.load_host_states(self.apex_dir)
        hosts = [hs.get("host") for hs in host_states if hs.get("host")]
        if not hosts:
            hosts = sorted({e["host"] for e in records if e.get("host")})
        table = self.query_one("#hosts-view", DataTable)
        table.clear()
        for host in hosts:
            table.add_row(host, telemetry.host_phase(records, host),
                          telemetry.host_health(records, host))

    def _refresh_cost(self, records: list[dict]) -> None:
        report = cost_report.analyze_run(records)
        lines = [
            f"llm calls (top): {len(report.get('top_calls', []))}",
            f"leads without verdict: {report.get('leads_without_verdict', 0)}",
            f"budget reclaimed: {report.get('budget', {}).get('reclaimed', 0)}",
            f"tool_frequency: {sorted(report.get('tool_frequency', {}).keys())}",
        ]
        self.query_one("#cost-body", Static).update("\n".join(lines))

    # -- actions -------------------------------------------------------------

    def action_show_view(self, view_id: str) -> None:
        self.query_one("#views", ContentSwitcher).current = view_id

    def action_pause_run(self) -> None:
        controls.pause(self.apex_dir)
        self._set_error("")

    def action_resume_run(self) -> None:
        controls.resume(self.apex_dir)
        self._set_error("")

    def action_toggle_history(self) -> None:
        self.source.reset_full()
        self.events.clear()
        self._poll()

    def _set_direct_form(self, show: bool) -> None:
        form = self.query_one("#direct-form")
        form.set_class(not show, "hidden")
        for field_id in ("#direct-host", "#direct-vuln", "#direct-hint"):
            self.query_one(field_id, Input).disabled = not show
        if show:
            self.query_one("#direct-host", Input).focus()
        else:
            self.query_one("#activity-view", ListView).focus()

    def action_toggle_direct_form(self) -> None:
        self._set_direct_form("hidden" in self.query_one("#direct-form").classes)

    def action_close_direct_form(self) -> None:
        self._set_direct_form(False)

    @on(Input.Submitted, "#direct-hint")
    def _submit_direct_form(self, event: Input.Submitted) -> None:
        self._send_direct()

    def _send_direct(self) -> None:
        host = self.query_one("#direct-host", Input).value.strip()
        vuln_class = self.query_one("#direct-vuln", Input).value.strip() or None
        hint = self.query_one("#direct-hint", Input).value.strip() or None
        try:
            controls.send_direction(self.apex_dir, seed_host=host,
                                     vuln_class=vuln_class, hint=hint)
        except ValueError as exc:
            self._set_error(f"direct failed: {exc}")
            return
        self._set_error("")
        for field_id in ("#direct-host", "#direct-vuln", "#direct-hint"):
            self.query_one(field_id, Input).value = ""
        self._set_direct_form(False)

    @on(ListView.Selected, "#activity-view")
    def _activity_selected(self, event: ListView.Selected) -> None:
        self._open_evidence(event.list_view.index)

    def _open_evidence(self, idx: int | None) -> None:
        # Invariant: _activity_refs length always equals the Activity ListView
        # row count -- both are built from the same tool_runs[-200:] slice in
        # _refresh_activity, so a future edit to one slice must update the other.
        if idx is None or idx >= len(self._activity_refs):
            return
        ref = self._activity_refs[idx]
        if not ref:
            self._set_error("no evidence file for this row")
            return
        root = self.apex_dir.resolve()
        path = (root / ref).resolve()
        if not path.is_relative_to(root):
            self._set_error("evidence path escapes the run directory")
            return
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            self._set_error(f"could not open evidence: {exc}")
            return
        self.query_one("#thinking-body", Static).update(text)
        self.action_show_view("thinking-view")

    def _set_alert(self, message: str) -> None:
        banner = self.query_one("#alert-banner", Static)
        banner.update(message)
        banner.set_class(not message, "hidden")

    def _set_error(self, message: str) -> None:
        banner = self.query_one("#error-banner", Static)
        banner.update(message)
        banner.set_class(not message, "hidden")
