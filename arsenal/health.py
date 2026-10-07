"""Tool health contracts: is a tool actually CAPABLE, not merely present?

`doctor`'s existing check is `which <binary>` (runner.doctor_check_cmd). That
passes for a nuclei whose templates are absent (exit 0, zero stdout, 10s for a
critical+high sweep) and for a gau whose archive providers refuse the rotating
proxy (exit 0, zero stdout). Both shipped 90 and 71 useless runs in
targets/trip-focus before anyone noticed. This module turns a tool card's
declared `health:` contract plus one ToolResult into a verdict -- and nothing
else: no docker, no network, no registry I/O. Pure, so every observed failure
mode is unit-testable from the recorded run data."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

REASONS = ("binary_missing", "timeout", "empty_output", "bad_format",
           "impossible_speed", "probe_error")

CONTRACTS = ("canary", "runtime")


@dataclass(frozen=True)
class Verdict:
    tool: str
    ok: bool
    reason: str | None = None
    detail: str = ""

    @property
    def degraded(self) -> bool:
        return not self.ok


def health_contract(tool: dict, which: str = "runtime") -> dict | None:
    """The `expect` mapping for one contract, or None when the tool declares no
    health block (back-compat: such a tool is existence-checked only).

    `canary` and `runtime` are deliberately separate contracts. The canary runs
    a fast local fixture; the runtime check judges the real invoke. Collapsing
    them would make nuclei's `min_duration_ms: 25000` fail its own 3-second
    local canary."""
    if which not in CONTRACTS:
        raise ValueError(f"unknown contract {which!r} (expected one of {CONTRACTS})")
    sub = ((tool or {}).get("health") or {}).get(which) or {}
    expect = sub.get("expect")
    return dict(expect) if expect else None


def _is_json(text: str) -> bool:
    try:
        json.loads(text)
    except (ValueError, TypeError):
        return False
    return True


def check_output(tool: dict, result, *, contract: str = "runtime") -> Verdict:
    """Judge one execution against the named contract. `result` is read
    structurally (getattr), so any ToolResult-shaped object works."""
    name = (tool or {}).get("name") or getattr(result, "tool", "?")
    exit_code = getattr(result, "exit_code", None)
    stdout = getattr(result, "stdout", "") or ""
    duration_ms = int(round((getattr(result, "duration_s", 0.0) or 0.0) * 1000))

    # Exit-code failures are contract-independent: a missing binary or a
    # timeout is broken no matter what the tool was asked to produce. Checked
    # before `ran`, because a 127 does technically "run" the docker exec.
    if exit_code == 127:
        return Verdict(name, False, "binary_missing",
                       "exit 127: not on PATH in the execution container")
    if exit_code == 124:
        return Verdict(name, False, "timeout", f"exit 124 after {duration_ms}ms")

    expect = health_contract(tool, contract)
    if expect is None:
        return Verdict(name, True)
    # A scope/confirm/egress refusal (exit 125/126, ran=False) says nothing
    # about the tool's health -- the gates did their job.
    if not getattr(result, "ran", False):
        return Verdict(name, True)

    min_bytes = expect.get("min_bytes")
    if min_bytes is not None:
        got = len(stdout.encode("utf-8", "replace"))
        if got < int(min_bytes):
            return Verdict(name, False, "empty_output",
                           f"{got} bytes < min_bytes {min_bytes}")

    min_ms = expect.get("min_duration_ms")
    if min_ms is not None and duration_ms < int(min_ms):
        return Verdict(name, False, "impossible_speed",
                       f"{duration_ms}ms < min_duration_ms {min_ms} "
                       "(tool returned far too fast to have done the work)")

    if expect.get("format") == "json" and not _is_json(stdout):
        return Verdict(name, False, "bad_format",
                       f"expected json, got {stdout[:60]!r}")

    must = expect.get("must_match")
    if must and not re.search(must, stdout, re.I):
        return Verdict(name, False, "bad_format", f"no match for /{must}/ in output")

    return Verdict(name, True)
