"""The DeepSeek think -> tool -> observe loop. Pure: the model call is injected
as create_fn so it is fully testable and the provider owns retry/error mapping."""
from __future__ import annotations

import json
import time
from typing import Callable

from amaterasu.agent.dispatch import extract_json as _extract_json


def run_loop(create_fn: Callable[[list], object], executor, messages: list, *,
             max_turns: int, timeout: int, extract_json=_extract_json) -> str:
    start = time.monotonic()
    last_text = ""
    for _ in range(max_turns):
        if time.monotonic() - start > timeout:
            break
        msg = create_fn(messages)               # may raise (provider maps it)
        messages.append(msg)                    # whole object -> carries reasoning_content
        tool_calls = getattr(msg, "tool_calls", None)
        if tool_calls:
            for tc in tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                result = executor.execute(tc.function.name, args)
                messages.append({"role": "tool", "tool_call_id": tc.id,
                                 "content": result})
            continue
        last_text = msg.content or ""
        if extract_json(last_text) is not None:
            return last_text
        return last_text                        # prose, no tools, no json -> done
    return last_text
