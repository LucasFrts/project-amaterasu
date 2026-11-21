"""Intra-session compaction for the hunt phase (docs/bounded-hunt-context.md B).

A hunt's turn budget is spent either as one long session (compaction off — the
historical behavior) or as a chain of short laps (compaction on). Each lap is a
fresh agent session whose transcript starts near-empty, seeded only by a compact
`carry_forward` summary the agent emits when it wants more turns — so transcript
growth is bounded to a single lap instead of the whole budget.

The agent signals continuation with a reply object
`{"status": "continue", "carry_forward": "<what I confirmed / ruled out / next step>"}`.
A candidate list or a consult request ends the chain immediately.

FIX 6 (early cut): when `early_cut_after` is set, compaction is on and the lead's budget
exceeds it, the first lap is capped at `early_cut_after` turns. If that checkpoint's reply asks to
continue but shows no reachable surface (`reply_surface_reached` is False), the lead is
cut deterministically with `kill_reason="surface_unreached_early_cut"`.
Impact-class-aware (conversion-ceiling fix, 2026-11-21): the first-lap checkpoint is
`config.early_cut_after_for(vuln_class, early_cut_after)` — a high-value/impact class
(idor / business-logic / deserialization / the IMPACT_CLASSES) gets the larger
`HUNT_EARLY_CUT_AFTER_TURNS_IMPACT` checkpoint so a momentum lead is not force-concluded
before it can turn surface into a candidate. Every other class keeps the tight cut, and a
no-surface lead is still cut (just at the larger checkpoint for an impact class), so cost
stays bounded.
FIX 7 (wall cap): both chain shapes stop once their cumulative lap wall-clock reaches
`HUNT_LEAD_WALL_CAP_S`, however many turns the laps counted.
"""
from __future__ import annotations

import re
import time
from math import ceil

from amaterasu.agent.consult import is_consult
from amaterasu.agent.dispatch import run_agent as _run_agent
from amaterasu.agent.evidence import is_waf_block_response

EARLY_CUT_KILL_REASON = "surface_unreached_early_cut"


def extract_carry_forward(data) -> str | None:
    """Return the carry-forward summary iff the reply is a continuation request
    (`status == "continue"` with a non-empty `carry_forward`), else None."""
    if isinstance(data, dict) and data.get("status") == "continue":
        cf = str(data.get("carry_forward", "")).strip()
        return cf or None
    return None


def reply_surface_reached(data, raw: str = "") -> bool:
    """Deterministic, self-report-independent read of ONE lap's reply: True iff
    `data` self-reports surface_reached, OR `data` is a candidate-shaped list/dict
    carrying non-empty response text that is not a WAF-block response, OR the lap's
    full text (`raw` — the prose wrapping a `continue` reply, where the hunter is
    instructed to state what it confirmed/ruled out) contains an HTTP-response-shaped
    fragment that is not itself a WAF-block match. Same formula
    orchestrator._verdict_reasoning uses at lead-close for the data-only part; the
    `raw` scan is the additive signal (the sd.state probe_memory diff is unavailable
    mid-lap)."""
    if isinstance(data, dict) and bool(data.get("surface_reached", False)):
        return True
    items = ([d for d in data if isinstance(d, dict)] if isinstance(data, list)
             else [data] if isinstance(data, dict) else [])
    for item in items:
        resp = str(item.get("response") or "").strip()
        if resp and not is_waf_block_response(resp[:120]):
            return True
    return _raw_shows_response(raw)


_STATUS_LINE = re.compile(r"\bHTTP/\d(?:\.\d)?\s+\d{3}\b")
# A bare 3-digit code is too noisy on its own (turn counts, CVE years, port
# numbers) — require it to co-occur with a response/outcome word the prompt's
# own "what you confirmed / ruled out" instruction would naturally produce.
_CODE_NEAR_OUTCOME = re.compile(
    r"\b\d{3}\b.{0,40}\b(returned|response|respond|status|got|replied)\b"
    r"|\b(returned|response|respond|status|got|replied)\b.{0,40}\b\d{3}\b",
    re.I)


def _raw_shows_response(raw: str) -> bool:
    text = str(raw or "")
    if not text:
        return False
    if not (_STATUS_LINE.search(text) or _CODE_NEAR_OUTCOME.search(text)):
        return False
    # The same fragment must not itself read as an edge/WAF block page — reuse
    # the existing detector, same as the data-field check above.
    return not is_waf_block_response(text)


def _run_early_cut(body_fn, in_scope, *, provider, model, max_turns, lap_turns,
                   early_cut_after, on_lap, lead_lap_cap, run_agent, vuln_class,
                   thinking, dedicated, skill_budget, role) -> dict:
    """Lap-chain with a mandatory first checkpoint of `early_cut_after` turns. Runs
    whether or not compaction is on for the lead (the first lap is the only mid-hunt
    read there is)."""
    from amaterasu.agent import config as _cfg
    cap = lead_lap_cap if lead_lap_cap is not None else _cfg.HUNT_LEAD_LAP_CAP
    carry = None
    last = None
    lap = 0
    turns_total = 0
    seen_turns = False
    wall_spent = 0.0
    # Impact-class-aware first checkpoint (conversion-ceiling fix): a high-value class
    # (idor / business-logic / deserialization / the IMPACT_CLASSES) gets a larger first
    # lap so a momentum lead is not force-concluded at the tight no-signal threshold
    # before it can turn surface into a candidate (confirmations land inside the first
    # lap, so a couple more turns is the whole difference). Every other class keeps the
    # aggressive `early_cut_after` cut, so cost stays bounded — this is NOT a global
    # budget raise, and a no-surface lead is still cut here (just at the larger
    # checkpoint for an impact class).
    first_cap = min(_cfg.early_cut_after_for(vuln_class, early_cut_after), max_turns)
    while True:
        this_cap = first_cap if lap == 0 else min(lap_turns, max_turns - turns_total)
        lap_start = time.monotonic()
        last = run_agent(role, body_fn(carry), in_scope, provider=provider,
                         model=model, max_turns=this_cap, vuln_class=vuln_class,
                         thinking=thinking, dedicated=dedicated, skill_budget=skill_budget)
        wall_spent += time.monotonic() - lap_start
        reported = last.get("turns_used")
        turns_total += reported or this_cap
        seen_turns = seen_turns or bool(reported)
        data = last["data"]
        if is_consult(data) or extract_carry_forward(data) is None:
            break                            # terminal / senior path — unchanged
        if lap == 0 and not reply_surface_reached(data, last.get("raw", "")):
            # Deterministic override: no surface at the first checkpoint -> stop, even
            # though the agent asked to continue.
            last["data"] = {"status": "capped", "kill_reason": EARLY_CUT_KILL_REASON}
            break
        carry = extract_carry_forward(data)
        if on_lap is not None and not on_lap(carry, lap):
            break
        lap += 1
        if (turns_total >= max_turns or lap >= cap
                or wall_spent >= _cfg.HUNT_LEAD_WALL_CAP_S):
            break
    last["turns_used"] = turns_total if seen_turns else None
    return last


def run_hunt(body_fn, in_scope, *, provider, model, max_turns,
             lap_turns, compaction, vuln_class=None, thinking=None,
             on_lap=None, lead_lap_cap=None, run_agent=_run_agent,
             dedicated=False, skill_budget=None, role="hunt",
             early_cut_after: int | None = None) -> dict:
    """Drive one hunt as either a single session or a compacted lap-chain.

    body_fn(carry) -> the hunt prompt body for a lap; `carry` is None on the first
    lap and the prior lap's carry-forward summary afterwards. Returns the final
    lap's run_agent result (same `{"role","raw","data"}` shape) so the orchestrator
    handles candidates / consults exactly as before.

    A budget that fits one lap (or compaction off) runs as a single session with
    the full `max_turns` — identical to the pre-compaction path.

    `on_lap(carry, lap_index) -> bool`, if given, is consulted after every lap that
    emitted a 'continue': True allows another lap, False stops the chain immediately.
    Regardless of `on_lap`, the chain never exceeds `lead_lap_cap` (falls back to
    `HUNT_LEAD_LAP_CAP`) total laps — the hard ceiling that bounds progress-gated
    extension so a lead can't run away.

    `early_cut_after` (FIX 6), when set, compaction is on and it is below `max_turns`,
    routes through the early-cut chain (`_run_early_cut`). Otherwise the legacy shapes.
    """
    # Early-cut needs compaction: the hunter is only offered `continue` when compaction is
    # on (orchestrator._hunt_body allow_continue), so a compaction-off lead cut at the
    # checkpoint could never extend and would be truncated to early_cut_after turns.
    if compaction and early_cut_after is not None and max_turns > early_cut_after:
        return _run_early_cut(body_fn, in_scope, provider=provider, model=model,
                              max_turns=max_turns, lap_turns=lap_turns,
                              early_cut_after=early_cut_after, on_lap=on_lap,
                              lead_lap_cap=lead_lap_cap, run_agent=run_agent,
                              vuln_class=vuln_class, thinking=thinking,
                              dedicated=dedicated, skill_budget=skill_budget, role=role)
    if not compaction or max_turns <= lap_turns:
        last = run_agent(role, body_fn(None), in_scope, provider=provider,
                         model=model, max_turns=max_turns, vuln_class=vuln_class,
                         thinking=thinking, dedicated=dedicated, skill_budget=skill_budget)
        last.setdefault("turns_used", None)
        return last

    from amaterasu.agent.config import HUNT_LEAD_LAP_CAP, HUNT_LEAD_WALL_CAP_S
    cap = lead_lap_cap if lead_lap_cap is not None else HUNT_LEAD_LAP_CAP
    base_laps = ceil(max_turns / lap_turns)
    carry = None
    last = None
    lap = 0
    # turns_used is the SUM across every lap of the chain (each lap is a fresh
    # agent session). None stays None unless at least one lap reported a count.
    turns_total = 0
    seen_turns = False
    wall_spent = 0.0                         # FIX 7: cumulative lap wall-clock

    while lap < min(base_laps if on_lap is None else cap, cap):
        lap_start = time.monotonic()
        last = run_agent(role, body_fn(carry), in_scope, provider=provider,
                         model=model, max_turns=lap_turns, vuln_class=vuln_class,
                         thinking=thinking, dedicated=dedicated, skill_budget=skill_budget)
        wall_spent += time.monotonic() - lap_start
        # Accumulate this lap's turns, but not into `last` yet — only the final
        # returned result carries the running total.
        t = last.get("turns_used")
        if t is not None:
            turns_total += t
            seen_turns = True
        data = last["data"]
        if is_consult(data):
            last["turns_used"] = turns_total if seen_turns else None
            return last                      # senior path — orchestrator owns it
        carry = extract_carry_forward(data)
        if carry is None:
            last["turns_used"] = turns_total if seen_turns else None
            return last                      # candidate / terminal reply -> done
        # a 'continue' was emitted; ask the caller whether to extend
        if on_lap is not None and not on_lap(carry, lap):
            break
        lap += 1
        if wall_spent >= HUNT_LEAD_WALL_CAP_S:
            break                            # wall budget spent even if laps remain
    last["turns_used"] = turns_total if seen_turns else None
    return last                              # laps exhausted -> return the last reply
