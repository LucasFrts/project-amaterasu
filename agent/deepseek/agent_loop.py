"""The DeepSeek think -> tool -> observe loop. Pure: the model call is injected
as create_fn so it is fully testable and the provider owns retry/error mapping."""
from __future__ import annotations

import json
import time
from typing import Callable

from amaterasu.agent.dispatch import extract_json as _extract_json

# Forced-harvest instruction (see docs/superpowers/specs/2026-07-13-hunt-forced-
# harvest-design.md). When the loop runs out of turns while the model is still
# tool-calling, a hunter's whole session used to be discarded (return ""). One
# final tools-off call turns its observations into a structured finding instead.
HARVEST_PROMPT = (
    "Turn budget reached. Do NOT call any more tools. Based ONLY on what you have "
    "already observed this session, output your CONFIRMED findings as a JSON array "
    "now — each with vuln_class, url, poc, proof_note, request, response. If nothing "
    "was confirmed, output []."
)


def run_loop(create_fn: Callable[[list], object], executor, messages: list, *,
             max_turns: int, timeout: int, extract_json=_extract_json,
             usage_sink=None, thoughts_sink=None, harvest_fn=None,
             token_budget: int | None = None) -> str:
    start = time.monotonic()
    last_text = ""
    for _ in range(max_turns):
        if time.monotonic() - start > timeout:
            break
        msg = create_fn(messages)               # may raise (provider maps it)
        messages.append(msg)                    # whole object -> carries reasoning_content
        u = getattr(msg, "usage", None)
        if usage_sink is not None and u is not None:
            usage_sink.append(u)
        tool_calls = getattr(msg, "tool_calls", None)
        if tool_calls:
            wall_hit = False
            if thoughts_sink is not None:
                thoughts_sink.append({
                    "text": (msg.content or "")[:400],
                    "reasoning": (getattr(msg, "reasoning_content", "") or "")[:1500],
                    "tool_calls": [
                        {"name": tc.function.name, "args": (tc.function.arguments or "")[:200]}
                        for tc in tool_calls
                    ],
                })
            for tc in tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                result = executor.execute(tc.function.name, args)
                messages.append({"role": "tool", "tool_call_id": tc.id,
                                 "content": result})
                # Wall-clock is checked after EACH tool call, not only at the top of the
                # turn: one slow call (or a batch of calls in one turn) must not run past
                # the budget before the next check. Breach -> harvest path below.
                if time.monotonic() - start > timeout:
                    wall_hit = True
                    break
            if wall_hit:
                break
            # Context-window guard (see OLLAMA_CTX_SAFETY_MARGIN): this turn's OWN
            # prompt already sits within the margin of the model's real ceiling —
            # transcript growth is monotonic, so the NEXT turn's (bigger) prompt
            # would risk the provider silently truncating it instead of raising.
            # Stop issuing turns now (tool results just appended above keep the
            # transcript self-consistent) and fall through to the harvest path
            # below, same as a normal max_turns exhaustion.
            if (token_budget is not None and u is not None
                    and getattr(u, "prompt_tokens", 0) >= token_budget):
                break
            continue
        # Any no-tool-call turn ends the loop — whether it carries a final
        # ```json``` block or is plain prose. dispatch.extract_json (called by
        # the caller) decides if there is parseable data.
        return msg.content or ""
    # Budget exhausted while still tool-calling: harvest the session's findings
    # with one final tools-off call, rather than discarding the whole hunt.
    if harvest_fn is not None:
        messages.append({"role": "user", "content": HARVEST_PROMPT})
        hmsg = harvest_fn(messages)
        messages.append(hmsg)
        if usage_sink is not None:
            u = getattr(hmsg, "usage", None)
            if u is not None:
                usage_sink.append(u)
        if thoughts_sink is not None:
            thoughts_sink.append({
                "text": "[harvest] " + (hmsg.content or "")[:400],
                "reasoning": (getattr(hmsg, "reasoning_content", "") or "")[:1500],
                "tool_calls": [],
            })
        return hmsg.content or ""
    return last_text
