"""Fable shadow-senior side-car: run a claude-fable-5 senior on the SAME consult
input as the live DeepSeek senior, in a background thread, and record both sides
to targets/<apex>/consults.jsonl for side-by-side comparison. Never feeds back
into the hunt; every failure is recorded, never raised."""
from __future__ import annotations

import json
import subprocess
import threading
import time as _time
from datetime import datetime, timezone
from pathlib import Path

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
    start = _time.monotonic()
    stub = {"advice": {}, "reasoning": "", "raw": "", "model": model,
            "latency_ms": 0, "cost_usd": None, "status": "error"}
    try:
        raw = run_fn(body, model=model, mcp_config=mcp_config,
                     allowed_tools=allowed_tools, max_turns=max_turns,
                     timeout=timeout)
    except Exception:
        stub["latency_ms"] = int(round((_time.monotonic() - start) * 1000))
        return stub
    parsed = parse_stream_json(raw)
    stub["latency_ms"] = int(round((_time.monotonic() - start) * 1000))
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


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_consults_records(records: list[dict]) -> list[dict]:
    """Merge a consults.jsonl record stream into paired dicts, keyed by
    consult_id, ordered by the DS record's ts. A `fable_update` overlays its
    `fable` onto the base record's fable half."""
    base: dict[str, dict] = {}
    for rec in records:
        cid = rec.get("consult_id")
        if not cid:
            continue
        if rec.get("kind") == "fable_update":
            if cid in base:
                base[cid]["fable"] = rec.get("fable", base[cid].get("fable", {}))
        else:
            base[cid] = dict(rec)
    return sorted(base.values(), key=lambda r: r.get("ts", ""))


class ShadowRunner:
    """Owns consults.jsonl (append lock) + the background Fable threads.

    submit() writes the DeepSeek half immediately and spawns a daemon thread
    that runs the Fable senior and appends the fable_update. Nothing here can
    raise into the hunt: the worker wraps everything and records status=error."""

    def __init__(self, consults_path, *, model="claude-fable-5", mcp_config=None,
                 allowed_tools=None, in_scope=None, timeout=600, run_fn=None):
        self.path = Path(consults_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.model = model
        self.mcp_config = mcp_config
        self.allowed_tools = allowed_tools if allowed_tools is not None else SHADOW_ALLOWED
        self.in_scope = in_scope or []
        self.timeout = timeout
        self.run_fn = run_fn
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._counter = 0

    def _append(self, record: dict) -> None:
        line = json.dumps(record, default=str) + "\n"
        with self._lock:
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)
            except OSError as exc:
                print(f"consult_shadow: append failed ({exc}) — continuing")

    def submit(self, *, host, url, vuln_class, body, request, context, deepseek) -> str:
        with self._lock:
            n = self._counter
            self._counter += 1
        consult_id = f"{host}-{n}"
        self._append({
            "consult_id": consult_id, "ts": _now_iso(), "host": host, "url": url,
            "vuln_class": vuln_class, "request": request, "context": context,
            "deepseek": deepseek, "fable": {"status": "pending"},
        })

        def _worker():
            try:
                fable = run_fable_senior(
                    body, model=self.model, mcp_config=self.mcp_config,
                    allowed_tools=self.allowed_tools, in_scope=self.in_scope,
                    timeout=self.timeout, run_fn=self.run_fn)
            except Exception:  # defense in depth — run_fable_senior already guards
                fable = {"advice": {}, "reasoning": "", "raw": "",
                         "model": self.model, "latency_ms": 0, "cost_usd": None,
                         "status": "error"}
            self._append({"consult_id": consult_id, "kind": "fable_update",
                          "fable": fable})

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self._threads.append(t)
        return consult_id

    def join(self, timeout: float = 120.0) -> None:
        """Best-effort drain at run teardown. Still-running threads leave their
        record at fable.status='pending' (the panel shows it as pending)."""
        deadline = _time.monotonic() + timeout
        for t in list(self._threads):
            remaining = max(0.0, deadline - _time.monotonic())
            t.join(timeout=remaining)
