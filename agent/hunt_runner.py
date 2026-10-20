"""Intra-session compaction for the hunt phase (docs/bounded-hunt-context.md B).

A hunt's turn budget is spent either as one long session (compaction off — the
historical behavior) or as a chain of short laps (compaction on). Each lap is a
fresh agent session whose transcript starts near-empty, seeded only by a compact
`carry_forward` summary the agent emits when it wants more turns — so transcript
growth is bounded to a single lap instead of the whole budget.

The agent signals continuation with a reply object
`{"status": "continue", "carry_forward": "<what I confirmed / ruled out / next step>"}`.
A candidate list or a consult request ends the chain immediately.
"""
from __future__ import annotations

from math import ceil

from amaterasu.agent.consult import is_consult
from amaterasu.agent.dispatch import run_agent as _run_agent


def extract_carry_forward(data) -> str | None:
    """Return the carry-forward summary iff the reply is a continuation request
    (`status == "continue"` with a non-empty `carry_forward`), else None."""
    if isinstance(data, dict) and data.get("status") == "continue":
        cf = str(data.get("carry_forward", "")).strip()
        return cf or None
    return None


def run_hunt(body_fn, in_scope, *, provider, model, max_turns,
             lap_turns, compaction, vuln_class=None, thinking=None,
             on_lap=None, lead_lap_cap=None, run_agent=_run_agent,
             dedicated=False, skill_budget=None, role="hunt") -> dict:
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
    """
    if not compaction or max_turns <= lap_turns:
        last = run_agent(role, body_fn(None), in_scope, provider=provider,
                         model=model, max_turns=max_turns, vuln_class=vuln_class,
                         thinking=thinking, dedicated=dedicated, skill_budget=skill_budget)
        last.setdefault("turns_used", None)
        return last

    from amaterasu.agent.config import HUNT_LEAD_LAP_CAP
    cap = lead_lap_cap if lead_lap_cap is not None else HUNT_LEAD_LAP_CAP
    base_laps = ceil(max_turns / lap_turns)
    carry = None
    last = None
    lap = 0
    # turns_used is the SUM across every lap of the chain (each lap is a fresh
    # agent session). None stays None unless at least one lap reported a count.
    turns_total = 0
    seen_turns = False

    while lap < min(base_laps if on_lap is None else cap, cap):
        last = run_agent(role, body_fn(carry), in_scope, provider=provider,
                         model=model, max_turns=lap_turns, vuln_class=vuln_class,
                         thinking=thinking, dedicated=dedicated, skill_budget=skill_budget)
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
    last["turns_used"] = turns_total if seen_turns else None
    return last                              # laps exhausted -> return the last reply
