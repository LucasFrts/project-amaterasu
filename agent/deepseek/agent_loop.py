"""The DeepSeek think -> tool -> observe loop. Pure: the model call is injected
as create_fn so it is fully testable and the provider owns retry/error mapping."""
from __future__ import annotations

import json
import time
from typing import Callable

from amaterasu.agent.dispatch import extract_json as _extract_json


def run_loop(create_fn: Callable[[list], object], executor, messages: list, *,
             max_turns: int, timeout: int, extract_json=_extract_json,
             usage_sink=None, thoughts_sink=None) -> str:
    start = time.monotonic()
    last_text = ""
    for _ in range(max_turns):
        if time.monotonic() - start > timeout:
            break
        msg = create_fn(messages)               # may raise (provider maps it)
        messages.append(msg)                    # whole object -> carries reasoning_content
        if usage_sink is not None:
            u = getattr(msg, "usage", None)
            if u is not None:
                usage_sink.append(u)
        tool_calls = getattr(msg, "tool_calls", None)
        if tool_calls:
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
            continue
        # Any no-tool-call turn ends the loop — whether it carries a final
        # ```json``` block or is plain prose. dispatch.extract_json (called by
        # the caller) decides if there is parseable data.
        return msg.content or ""
    return last_text
