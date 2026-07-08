"""Fable shadow-senior side-car: run a claude-fable-5 senior on the SAME consult
input as the live DeepSeek senior, in a background thread, and record both sides
to targets/<apex>/consults.jsonl for side-by-side comparison. Never feeds back
into the hunt; every failure is recorded, never raised."""
from __future__ import annotations

import json
import subprocess
import time

from amaterasu.agent.dispatch import extract_json
from amaterasu.agent.provider import _matched_marker

# Read-only senior hands ONLY. The shadow must never send attack traffic, so it
# gets rag_search + burp(read) + file reads — never the arsenal attack tools.
SHADOW_ALLOWED = ["mcp__rag__rag_search", "mcp__burp__*", "Read",
                  "Bash(cat:*)", "Bash(jq:*)"]


def parse_stream_json(text: str) -> dict:
    """Flatten a `claude -p --output-format stream-json` transcript into
    {reasoning, result, cost_usd, is_error}. Thinking blocks across all
    assistant messages are concatenated into `reasoning`; the terminal
    `result` object supplies the final text + cost + error flag. Junk /
    partial lines are skipped."""
    reasoning_parts: list[str] = []
    result, cost_usd, is_error = "", None, False
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("type") == "assistant":
            content = (obj.get("message") or {}).get("content") or []
            for block in content:
                if isinstance(block, dict) and block.get("type") == "thinking":
                    t = str(block.get("thinking", "")).strip()
                    if t:
                        reasoning_parts.append(t)
        elif obj.get("type") == "result":
            result = obj.get("result") or ""
            cost_usd = obj.get("total_cost_usd")
            is_error = bool(obj.get("is_error"))
    return {"reasoning": "\n\n".join(reasoning_parts), "result": result,
            "cost_usd": cost_usd, "is_error": is_error}


def thoughts_to_text(thoughts) -> str:
    """Flatten the DeepSeek telemetry thoughts_sink (list of {text, reasoning,
    tool_calls}) into a single readable reasoning string for the record."""
    if not thoughts:
        return ""
    parts: list[str] = []
    for t in thoughts:
        if not isinstance(t, dict):
            continue
        reasoning = str(t.get("reasoning", "")).strip()
        if reasoning:
            parts.append(reasoning)
        text = str(t.get("text", "")).strip()
        if text:
            parts.append(text)
    return "\n\n".join(parts)


def build_command(body: str, *, model: str, mcp_config, allowed_tools: list[str],
                  max_turns: int) -> list[str]:
    """The exact `claude -p` argv for a read-only stream-json senior run."""
    cmd = ["claude", "-p", body,
           "--model", model,
           "--output-format", "stream-json", "--verbose",
           "--permission-mode", "bypassPermissions",
           "--max-turns", str(max_turns),
           "--disable-slash-commands"]
    if mcp_config:
        cmd += ["--mcp-config", str(mcp_config), "--strict-mcp-config",
                "--allowedTools", ",".join(allowed_tools)]
    return cmd


def default_run_fn(body, *, model, mcp_config, allowed_tools, max_turns, timeout) -> str:
    """Run the Fable senior subprocess and return stdout. May raise subprocess
    errors, timeout, etc. — the caller (`run_fable_senior`) handles all failures."""
    cmd = build_command(body, model=model, mcp_config=mcp_config,
                        allowed_tools=allowed_tools, max_turns=max_turns)
    p = subprocess.run(cmd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return p.stdout or ""


def run_fable_senior(body, *, model, mcp_config, allowed_tools, in_scope,
                     timeout: int = 600, max_turns: int = 30, run_fn=None) -> dict:
    """Dispatch the Fable senior and normalize the reply. Never raises: any
    failure (subprocess error, timeout, usage/auth limit, error result,
    non-JSON) returns status='error' with advice={} and whatever text we got."""
    run_fn = run_fn or default_run_fn
    start = time.monotonic()
    stub = {"advice": {}, "reasoning": "", "raw": "", "model": model,
            "latency_ms": 0, "cost_usd": None, "status": "error"}
    try:
        raw = run_fn(body, model=model, mcp_config=mcp_config,
                     allowed_tools=allowed_tools, max_turns=max_turns,
                     timeout=timeout)
    except Exception:
        stub["latency_ms"] = int(round((time.monotonic() - start) * 1000))
        return stub
    parsed = parse_stream_json(raw)
    stub["latency_ms"] = int(round((time.monotonic() - start) * 1000))
    stub["raw"] = parsed["result"] or raw[:2000]
    stub["reasoning"] = parsed["reasoning"]
    stub["cost_usd"] = parsed["cost_usd"]
    # Usage/auth/limit notice — never parse as advice.
    if _matched_marker(parsed["result"]) or _matched_marker(raw):
        return stub
    if parsed["is_error"]:
        return stub
    advice = extract_json(parsed["result"])
    stub["advice"] = advice if isinstance(advice, dict) else {}
    stub["status"] = "ok"
    return stub
