"""MCP server exposing a CURATED subset of the arsenal to the hunt agent.

Every tool routes back through arsenal.runner.run_tool (the ONLY exec path), so
the fail-closed scope gate and egress threading are preserved by construction.
Aggressive tools are on by default but railed (arg policy + required justification
+ audit + runner confirm). Output is bounded HERE (not in the agent loop) so a big
scan cannot balloon the transcript on either provider."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from amaterasu.arsenal.runner import ToolResult, run_tool, resolve_egress
from amaterasu.agent.deepseek.tools import cap_observation

# Scanners that emit one finding per stdout line — parse a count + a few top lines.
_LINE_SCANNERS = {"nuclei", "dalfox", "ffuf"}


def _summarize(name: str, res: ToolResult) -> dict:
    """Bounded, structured view of a ToolResult. Small + more useful as evidence
    than the raw dump; the true stdout length is kept in `raw_len` for telemetry."""
    raw_src = res.stdout or res.stderr or ""
    finding_count = None
    top: list[str] = []
    if name in _LINE_SCANNERS and res.stdout:
        nonempty = [ln for ln in res.stdout.splitlines() if ln.strip()]
        finding_count = len(nonempty)
        top = nonempty[:5]
    return {
        "tool": name,
        "exit_code": res.exit_code,
        "ran": res.ran,
        "scope_ok": res.scope_ok,
        "duration_s": res.duration_s,
        "finding_count": finding_count,
        "top": top,
        "raw": cap_observation(raw_src),
        "raw_len": len(raw_src),
    }
