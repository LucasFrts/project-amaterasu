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
from amaterasu.agent.tui.aggregate import RunState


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
    elapsed_s: float | None,
    cost_usd: float,
    findings_count: int,
) -> str:
    """The run-identity line that replaces Textual's default `Header`
    ("CockpitApp" + a clock). Portuguese, operator-facing. Fields are
    everything cheaply and deterministically available off `RunState` +
    the app's own `apex`/wall clock — `egress` is deliberately NOT
    included here: no event in the current `events.jsonl` schema carries
    it, so showing it would mean inventing data rather than reading it
    (see the integration-fix report's design-question section)."""
    mins, secs = divmod(int(elapsed_s or 0), 60)
    hours, mins = divmod(mins, 60)
    elapsed = f"{hours}h{mins:02d}m" if hours else f"{mins}m{secs:02d}s"
    return (
        f"alvo: {apex or '—'}  •  tempo: {elapsed}  •  "
        f"custo: ${cost_usd:.2f}  •  achados: {findings_count}"
    )


def _truncate(text: str, width: int) -> str:
    """Truncate `text` to at most `width` columns, marking the cut with an
    ellipsis. Never raises on a degenerate (<=0) width."""
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width == 1:
        return text[:1]
    return text[: width - 1] + "…"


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
        return _truncate(_fmt_phase_strip(config.PHASES, self._phase), self.width_hint)

    def update(
        self,
        state: RunState,
        *,
        running: bool,
        thinking: str,
        apex: str | None = None,
        elapsed_s: float | None = None,
        stale: bool = False,
    ) -> None:
        """Redraw from a `RunState` snapshot plus the derived values the
        caller already computed (`running` drives the spinner, `thinking`
        is the one-line banner from `thinking.compose_thinking`, `apex`/
        `elapsed_s` feed the meta line — see `_fmt_meta_line`).

        `stale=True` (the caller passes `not running`, computed off the
        FULL cold-folded state, never the live-tail ring alone) surfaces a
        standing, Portuguese banner naming the `h` ("Histórico completo")
        action. The live-tail event source deliberately starts at the last
        `session_start` (correct for tailing a run that is still writing),
        but for a finished or long-stalled run that means the visible feed
        can be almost empty while the file holds thousands of prior
        events — and an almost-empty screen is indistinguishable from a
        quiet-but-healthy run, which is exactly the ambiguity this cockpit
        exists to remove. Controller ruling, 2026-10-23 integration-fix
        pass: starting at the last session stays; the gap must say so on
        screen instead of rendering silently incomplete.

        Every string reaching a `Static.update()` here is passed through
        `rich.markup.escape` first — `Static` parses its argument as
        Textual console markup by default, so a literal "[" in the phase
        strip or in dynamic text (an agent/host id, a thinking summary)
        would otherwise be consumed as a markup tag instead of rendered
        (see `_fmt_phase_strip`'s docstring)."""
        self._phase = state.phase or None
        cost_usd = sum(b.get("cost_usd") or 0.0 for b in state.cost.cost_by_phase.values())
        meta = _fmt_meta_line(
            apex=apex, elapsed_s=elapsed_s, cost_usd=cost_usd,
            findings_count=len(state.findings))
        try:
            self.query_one("#meta-line", Static).update(_escape_markup(meta))
            self.query_one("#phase-strip", Static).update(
                _escape_markup(self.render_phase_strip()))
            self.query_one("#spinner", LoadingIndicator).display = running
            self.query_one("#thinking-banner", Static).update(_escape_markup(thinking))
            stale_banner = self.query_one("#stale-banner", Static)
            if stale:
                stale_banner.update(
                    "execução encerrada ou parada — mostrando apenas desde o "
                    "último início de sessão; pressione h para ver o histórico completo")
            stale_banner.set_class(not stale, "hidden")
        except NoMatches:
            # Not mounted yet (e.g. a unit test constructing Chrome(width=N)
            # without compose()) — render_phase_strip() stays usable.
            pass
