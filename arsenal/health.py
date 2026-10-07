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


# --- what can abort a run, and what the operator reads when it does ----------

FIX_HINTS = {
    "binary_missing": "install it in arsenal/docker/Dockerfile and rebuild "
                      "(docker compose -f arsenal/docker/docker-compose.yml build)",
    "timeout": "raise the tool's `timeout:` in arsenal/tools.yaml, or narrow its "
               "wordlist/scope so it finishes inside the cap",
    "empty_output": "the binary runs but produces nothing — check its data files "
                    "(wordlists, templates) and whether its network tier reaches "
                    "its sources (gau/crt.sh need net_class third-party-passive)",
    "bad_format": "the tool answered, but not in the shape the contract expects — "
                  "check for a missing runtime dep (leaklens/katana need chromium "
                  "in the container) before changing the contract",
    "impossible_speed": "returned far too fast to have done the work — for nuclei "
                        "this is absent templates: run `nuclei -update-templates` "
                        "in the image build",
    "probe_error": "the probe itself failed — check the container is up and the "
                   "egress tier for this tool's net_class is reachable",
}


def fix_hint(verdict: Verdict) -> str:
    """One actionable sentence for a degraded verdict; empty string for ok."""
    if verdict.ok:
        return ""
    return FIX_HINTS.get(verdict.reason or "", "no hint registered for this reason")


def required_tools(tools: list[dict], phases) -> set[str]:
    """Tool names whose health BLOCKS a run over `phases`.

    A tool's own `health.required_for` is authoritative. A tool with no health
    block can never block: there is nothing to check. Its absence is still
    reported by the `which` sweep in runner.doctor()."""
    want = {str(p).strip() for p in (phases or []) if str(p).strip()}
    out: set[str] = set()
    for tool in tools or []:
        health = (tool or {}).get("health") or {}
        if (health.get("degrade_policy") or "warn") != "block":
            continue
        if want & {str(p) for p in health.get("required_for") or []}:
            out.add(tool["name"])
    return out


def bare_egress_tools(tools: list[dict]) -> set[str]:
    """Names of every tool that egresses on the REAL IP regardless of the
    run's --egress tier.

    `net_class: third-party-passive` (gau, crt.sh, subfinder's passive
    sources) routes to HOST_EXEC on every tier — see
    `arsenal/egress/wrapper.py::plan_egress` — because those providers refuse
    the rotating VPNGate pool. The spec (§3 accepted-risk) requires every such
    run to log a warning naming the tools; this is the pure lookup that
    warning is built from. Pure: no I/O, just reading each tool's declared
    `health.net_class`."""
    return {t["name"] for t in tools or []
            if ((t or {}).get("health") or {}).get("net_class")
            == "third-party-passive"}


@dataclass(frozen=True)
class HealthReport:
    verdicts: tuple

    @property
    def degraded(self) -> tuple:
        return tuple(v for v in self.verdicts if v.degraded)

    @property
    def ok(self) -> bool:
        return not self.degraded

    def blocking(self, required: set) -> tuple:
        """Degraded verdicts for tools the requested phases actually need."""
        return tuple(v for v in self.degraded if v.tool in (required or set()))

    def lines(self) -> list[str]:
        """Pure report builder, same contract as runner._doctor_lines."""
        if self.ok:
            return [f"arsenal health: all {len(self.verdicts)} probed tools OK"]
        out = [f"arsenal health: {len(self.degraded)}/{len(self.verdicts)} "
               "probed tools DEGRADED"]
        for v in self.degraded:
            out.append(f"  {v.tool}: {v.reason} — {v.detail}")
            out.append(f"    -> {fix_hint(v)}")
        return out


def probe_plan(tool: dict):
    """(argv, canary_net, net_class) for a tool's canary, or None if it has none.

    Two orthogonal axes, deliberately: `canary.net` says WHERE the probe's own
    traffic goes ("local" = the baked-in fixture on 127.0.0.1:9901, "tier" = the
    tool's real network class), while `net_class` says how the tool's REAL
    traffic is routed. A local canary proves the whole chain (binary, templates,
    wordlists, parser) without sending one packet to any target."""
    import shlex
    health = (tool or {}).get("health") or {}
    canary = health.get("canary") or {}
    cmd = canary.get("cmd")
    if not cmd:
        return None
    return (shlex.split(cmd),
            canary.get("net") or "local",
            health.get("net_class") or "proxied")
