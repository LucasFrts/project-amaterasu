"""Visual vocabulary for the cockpit TUI.

Spec §11. This module is the single place color decisions are made —
`badge()` is the only call site that applies a style to text. Everything
here is pure Python (no Textual import, no running app, no terminal) so it
is fully testable in isolation; the layout rules it implies are expressed in
`cockpit.tcss`, not here.

Hard rules this module exists to enforce (see the task brief for the full
reasoning):
  - Borders group, they never surround — no outer-frame border.
  - At most 3-4 colors visible at once; roles, never raw colors.
  - Never color a whole line, only the badge.
  - Never color alone — a badge is always glyph + text, color is additive.
  - Respect `NO_COLOR` and `TERM=dumb`: under either, color is dropped but
    the glyph (already baked into the caller's `glyph` argument, generally
    one of `liveness.GLYPHS`) still carries the whole message.
"""
from __future__ import annotations

import os
from typing import Literal, Mapping

from rich.text import Text

Breakpoint = Literal["tiny", "narrow", "compact", "full", "wide"]

# Semantic style names -> Textual theme tokens. Tokens only, never hex, so
# the visual language adapts to whatever theme is active (dark/light/custom)
# instead of being pinned to one palette. Kept to the handful of roles the
# views actually need — adding a new one should mean a new distinction the
# operator must make at a glance, not a new color for its own sake.
STYLES: dict[str, str] = {
    # Phase / run health
    "phase_running": "$accent",
    "phase_done": "$text-muted",
    "phase_blocked": "$error",
    # Agent liveness (mirrors amaterasu.agent.tui.liveness.Status)
    "agent_active": "$success",
    "agent_thinking": "$accent",
    "agent_starting": "$text-muted",
    "agent_stalled": "$error",
    "agent_inactive": "$text-muted",
    # Findings / evidence strength
    "finding_critical": "$error",
    "finding_confirmed": "$success",
    "evidence_strong": "$success",
    "evidence_weak": "$warning",
    # Scope / safety gate
    "gate_allowed": "$success",
    "gate_denied": "$error",
    # Review-gate state (views/findings.py): the 7-Question Gate has
    # passed this item vs. it is still an unreviewed candidate. Distinct
    # names from "finding_confirmed"/"evidence_weak" above on purpose --
    # those are about evidence STRENGTH, this is about whether the gate
    # has run at all, and conflating the two is exactly the "unreviewed
    # candidate reads like a completed finding" defect this view exists
    # to prevent.
    "gate_passed": "$success",
    "gate_pending": "$warning",
    # Lead verdict state (views/leads.py): did a closed lead reach a real
    # conclusion (confirmed/negative) or did the pipeline merely run out of
    # budget on it, vs. a lead with no verdict at all yet. Five distinct
    # names on purpose -- "budget cut" and "real negative" must never share
    # a style, since conflating "ran out of turns" with "investigated and
    # found nothing" is exactly the defect this view exists to prevent.
    "lead_confirmed": "$success",
    "lead_negative": "$text-muted",
    "lead_budget_cut": "$warning",
    "lead_in_progress": "$accent",
    # A lead still lacking a verdict on a FINISHED run -- distinct from
    # "lead_in_progress" (which implies work is still happening): this is
    # unfinished work the run never got back to, worth the operator's
    # attention, so it gets the same alert tier as a blocked phase.
    "lead_unfinished": "$error",
    # Input / empty states
    "input_empty": "$text-muted",
    "input_active": "$boost",
}


def breakpoint_for(width: int) -> Breakpoint:
    """Classify a terminal width into the cockpit's layout breakpoint.

    Boundaries (spec §11): <40 tiny, 40-60 narrow, 60-100 compact,
    100-140 full, >140 wide. All boundaries are inclusive on their lower
    edge per the brief's own test (`breakpoint_for(40) == "narrow"`,
    `breakpoint_for(60) == "compact"`, etc.).
    """
    if width < 40:
        return "tiny"
    if width < 60:
        return "narrow"
    if width < 100:
        return "compact"
    if width < 140:
        return "full"
    return "wide"


def roster_width(total: int) -> int:
    """Roster column width: `clamp(total // 3, 20, 36)`."""
    return max(20, min(36, total // 3))


def truncate(text: str, width: int) -> str:
    """Truncate `text` to at most `width` columns, marking the cut with a
    single "…". Never raises on a degenerate (<=0) width. The one
    truncation convention for the whole cockpit — `widgets/chrome.py`'s
    phase strip and `widgets/roster.py`'s host/agent labels both route
    through this rather than each growing their own copy (chrome.py did,
    once; this is that logic promoted here so roster.py could reuse it
    instead of wrapping mid-word, which was itself a bug: a long host name
    wrapping onto a second line broke the one-row-per-entity layout the
    roster's eviction/sort logic assumes)."""
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width == 1:
        return text[:1]
    return text[: width - 1] + "…"


def colors_enabled(env: Mapping[str, str]) -> bool:
    """Whether color should render, honoring `NO_COLOR` and `TERM=dumb`.

    Either env var disables color outright, regardless of value for
    `NO_COLOR` (its mere presence is the signal per the NO_COLOR convention).
    """
    if env.get("NO_COLOR") is not None:
        return False
    if env.get("TERM") == "dumb":
        return False
    return True


def badge(style_name: str, glyph: str, text: str, env: Mapping[str, str] | None = None) -> Text:
    """Render `"{glyph} {text}"` as a `rich.text.Text`, colored by `style_name`.

    This is the single call site every view should route through to color
    anything — it is what makes "color only the badge" and "color always
    paired with a glyph" structurally true rather than a convention views
    have to remember. `env` defaults to the real process environment
    (`os.environ`) when omitted; tests pass a bare dict to pin a scenario.
    """
    if style_name not in STYLES:
        raise KeyError(
            f"badge(): unknown style_name {style_name!r} — not in theme.STYLES. "
            "A silent fallback here would render exactly like a deliberate "
            "NO_COLOR result, which is the one thing this module must never do."
        )
    plain = f"{glyph} {text}"
    if not colors_enabled(env if env is not None else os.environ):
        return Text(plain, style="")
    return Text(plain, style=STYLES[style_name])
