"""Chrome strip: phase progress, spinner, thinking line, alert banners.

Spec §4/§11, Task 7. Pure rendering over a `RunState` snapshot — no polling,
no file I/O. `render_phase_strip()` is exposed standalone (and truncates to
the widget's own width) so it stays testable without mounting a live app.

`_fmt_phase_strip` lives here now (moved out of `app.py`, which keeps only a
backward-compatible re-export for the pre-existing test that imports it from
there) — this is the "phase strip" the wiring checklist in CLAUDE.md points
at; see that checklist's item 5.
"""
from __future__ import annotations

from rich.markup import escape as _escape_markup
from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import LoadingIndicator, Static

from amaterasu.agent import config
from amaterasu.agent.notify import format_alert
from amaterasu.agent.tui import theme
from amaterasu.agent.tui.aggregate import RunState
from amaterasu.agent.tui.liveness import format_duration


def _fmt_phase_strip(phases: list[str], current: str | None) -> str:
    """Render the phase strip, bracketing the current phase.

    The brackets here are plain text, not Textual console markup — the
    caller (`Chrome.update`) MUST escape the result with
    `rich.markup.escape` before handing it to `Static.update()`, or
    Textual parses "[recon]" as an (invalid) style tag named "recon" and
    silently swallows the literal text instead of rendering it. That bug
    shipped once already (see `agent/tui/README.md` / the integration-fix
    report) and read as "the phase strip truncates the first phase at the
    left edge" — it was never a width/truncation bug at all."""
    parts = []
    for p in phases:
        parts.append(f"[{p}]" if p == current else p)
    return "  ".join(parts) if parts else "(no phases)"


def _fmt_meta_line(
    *,
    apex: str | None,
    duration_s: float | None,
    cost_usd: float,
    findings_count: int,
) -> str:
    """The run-identity line that replaces Textual's default `Header`
    ("CockpitApp" + a clock). Portuguese, operator-facing. Fields are
    everything cheaply and deterministically available off `RunState` +
    the app's own `apex` — `egress` is deliberately NOT included here: no
    event in the current `events.jsonl` schema carries it, so showing it
    would mean inventing data rather than reading it (see the
    integration-fix report's design-question section).

    `duration_s` is the RUN's own duration (`RunState.last_event_ts -
    first_event_ts`, both parsed off the events' own `ts`), not how long
    this cockpit process has been attached to it. The first version of
    this line called that field "tempo" while actually measuring
    cockpit-attach wall-clock time — a label that claimed something the
    number did not mean. `None` (no parseable event timestamp folded yet)
    renders as "—", never a fabricated "0m". Uses `liveness.
    format_duration` — the same bounded minutes→hours→days→phrase scale
    the roster's "parado"/"encerrado" context uses, for the same reason:
    a run can legitimately be as old as the log it's reading, and an
    unbounded number stops being readable long before 102 days."""
    duration = format_duration(duration_s) if duration_s is not None else "—"
    return (
        f"alvo: {apex or '—'}  •  duração: {duration}  •  "
        f"custo: ${cost_usd:.2f}  •  achados: {findings_count}"
    )


class Chrome(Widget):
    """The run's always-visible status strip: phase progress + spinner +
    thinking line + error/alert banners. Never a navigable view."""

    def __init__(
        self,
        *,
        width: int = 80,
        name: str | None = None,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self.width_hint = width
        self._phase: str | None = None
        # Task 18 alert state. `_alert_visible` is a plain Python flag, not
        # a DOM read -- `Chrome(width=N)` is explicitly supported unmounted
        # (see `update()`'s own NoMatches guard below), and a test
        # constructing one that way must still be able to read it.
        self._alert_visible = False
        self._alert_kind: str | None = None
        # How many CONFIRMED findings (`detail["confirmed"]` truthy)
        # `on_state()` has folded as of its most recent call, and how many
        # of those the operator has acknowledged ("a") -- see `on_state()`
        # and `acknowledge()`. `RunState.findings` is append-only
        # (aggregate.py), so a count comparison is enough to tell "a NEW
        # confirmed finding landed" from "the same ones are still there"
        # without tracking individual finding identities.
        self._confirmed_finding_count = 0
        self._acked_through = 0

    def compose(self) -> ComposeResult:
        yield Static("", id="meta-line")
        with Horizontal(id="status-row"):
            yield Static(_escape_markup(_fmt_phase_strip(config.PHASES, None)), id="phase-strip")
            yield LoadingIndicator(id="spinner")
        yield Static("idle", id="thinking-banner")
        yield Static("", id="stale-banner", classes="hidden")
        yield Static("", id="error-banner", classes="hidden")
        yield Static("", id="alert-banner", classes="hidden")

    def render_phase_strip(self) -> str:
        return theme.truncate(_fmt_phase_strip(config.PHASES, self._phase), self.width_hint)

    @property
    def alert_visible(self) -> bool:
        """Whether the persistent alert banner is currently showing."""
        return self._alert_visible

    def alert(self, kind: str, text: str) -> None:
        """Raise the one-slot alert banner. `kind` is one of
        `{"finding", "stalled", "human_needed"}` per the task-18 interface,
        kept on `self._alert_kind` for a future caller that wants to tell
        them apart -- today only `on_state()` ever calls this, and only
        with `"finding"` (a newly confirmed finding): `"stalled"` renders
        in the status bar / Health view instead (it is a continuous
        condition, not a one-off event a one-slot banner model fits), and
        a critical `"human_needed"` opens the credentials modal instead of
        a banner (see `app.py`'s `_maybe_open_human_needed_modal` for why:
        a one-line banner the next record overwrites, with no way to
        respond, is the exact defect this task exists to fix)."""
        self._alert_kind = kind
        self._alert_visible = True
        try:
            banner = self.query_one("#alert-banner", Static)
            banner.update(_escape_markup(text))
            banner.remove_class("hidden")
        except NoMatches:
            # Not mounted yet -- same posture as `update()`'s own guard.
            pass

    def acknowledge(self) -> None:
        """Dismiss the alert banner (bound to `a` in app.py).

        Records how many confirmed findings have been folded as of THIS
        acknowledgement (`_acked_through`), so a later `on_state()` call
        that re-folds the SAME confirmed findings (nothing new happened)
        never re-raises the banner -- only a confirmed finding past this
        count does. An acknowledged banner stays acknowledged."""
        self._acked_through = self._confirmed_finding_count
        self._alert_visible = False
        self._alert_kind = None
        try:
            banner = self.query_one("#alert-banner", Static)
            banner.update("")
            banner.add_class("hidden")
        except NoMatches:
            pass

    def on_state(self, state: RunState) -> None:
        """Confirmed-finding alert trigger (Task 18, spec §10) — the only
        one of the three alert triggers Chrome itself raises (the other
        two are the status bar's stall count / Health view's `travados`
        section, and the credentials modal; see app.py).

        Matches `agent.notify`'s desktop policy by INTENT, not by calling
        `should_desktop_notify` directly: that function's own docstring
        commits to "confirmed finding events" reaching the desktop, but
        `aggregate.py`'s `_h_finding` folds BOTH the real validate-phase
        confirmed finding AND an unconfirmed hunt-phase candidate
        (`detail={"confirmed": False}`, `orchestrator.py`'s hunt loop)
        under the identical `"finding"` event type -- calling
        `should_desktop_notify("finding", ...)` here would (as written
        today) return True for either one, which is exactly what this
        task's correctness bar forbids: an unconfirmed candidate must not
        alert. So this reads `detail["confirmed"]` directly, the one bit
        `should_desktop_notify` does not itself check, rather than
        reproducing a second, looser copy of its gate.

        `RunState.findings` is append-only, so a plain count of the
        confirmed ones is enough to detect a genuinely new one without
        tracking individual finding identities."""
        confirmed = [f for f in state.findings if f.get("confirmed")]
        self._confirmed_finding_count = len(confirmed)
        if self._confirmed_finding_count > self._acked_through:
            latest = confirmed[-1]
            _title, body = format_alert("finding", latest.get("host"), latest)
            self.alert("finding", body)

    def update(
        self,
        state: RunState,
        *,
        running: bool,
        thinking: str,
        apex: str | None = None,
        end_evidence: str | None = None,
    ) -> None:
        """Redraw from a `RunState` snapshot plus the derived values the
        caller already computed (`running` drives the spinner, `thinking`
        is the one-line banner from `thinking.compose_thinking`). `apex`
        feeds the meta line alongside `state.first_event_ts`/
        `last_event_ts` (the run's own duration — see `_fmt_meta_line`);
        there is no separate `elapsed_s` parameter any more, because the
        one that used to exist here measured how long THIS COCKPIT
        PROCESS had been attached, not the run, while the field was
        labelled "tempo" (run time) — a label that claimed something the
        number did not mean. The run's own duration lives on `state`
        already (folded off the events themselves), so there is nothing
        left for the caller to compute or pass in.

        `end_evidence` (`"known"`/`"inferred"`/`None` from
        `app.py::_run_end_evidence`; any non-None value means the run is
        over; derived from the FULL cold-folded state, never the live-tail
        ring alone) surfaces a standing, Portuguese banner naming the `h`
        ("Histórico completo") action. The live-tail event source
        deliberately starts at the last `session_start` (correct for
        tailing a run that is still writing), but for a finished or
        long-stalled run that means the visible feed can be almost empty
        while the file holds thousands of prior events — and an
        almost-empty screen is indistinguishable from a quiet-but-healthy
        run, which is exactly the ambiguity this cockpit exists to remove.
        Controller ruling, 2026-10-23 integration-fix pass: starting at
        the last session stays; the gap must say so on screen instead of
        rendering silently incomplete. The SAME `run_ended` boolean this
        caller passes here is also threaded into `liveness.compute_status`
        (via `Roster.update(..., run_ended=...)` and the Hosts view) so
        the banner and the roster/status-bar never contradict each other
        again — a run cannot simultaneously be "encerrada" here and
        "2 travados" eleven lines down.

        Every string reaching a `Static.update()` here is passed through
        `rich.markup.escape` first — `Static` parses its argument as
        Textual console markup by default, so a literal "[" in the phase
        strip or in dynamic text (an agent/host id, a thinking summary)
        would otherwise be consumed as a markup tag instead of rendered
        (see `_fmt_phase_strip`'s docstring)."""
        self._phase = state.phase or None
        cost_usd = sum(b.get("cost_usd") or 0.0 for b in state.cost.cost_by_phase.values())
        duration_s = None
        if state.first_event_ts is not None and state.last_event_ts is not None:
            duration_s = state.last_event_ts - state.first_event_ts
        meta = _fmt_meta_line(
            apex=apex, duration_s=duration_s, cost_usd=cost_usd,
            findings_count=len(state.findings))
        try:
            self.query_one("#meta-line", Static).update(_escape_markup(meta))
            self.query_one("#phase-strip", Static).update(
                _escape_markup(self.render_phase_strip()))
            self.query_one("#spinner", LoadingIndicator).display = running
            self.query_one("#thinking-banner", Static).update(_escape_markup(thinking))
            stale_banner = self.query_one("#stale-banner", Static)
            if end_evidence:
                what = (
                    "execução encerrada (fim de sessão registrado)"
                    if end_evidence == "known" else
                    "execução aparentemente encerrada (sem marcador de fim)")
                stale_banner.update(
                    f"{what} — só desde o último início de sessão; "
                    "h = histórico completo")
            stale_banner.set_class(not end_evidence, "hidden")
        except NoMatches:
            # Not mounted yet (e.g. a unit test constructing Chrome(width=N)
            # without compose()) — render_phase_strip() stays usable.
            pass
