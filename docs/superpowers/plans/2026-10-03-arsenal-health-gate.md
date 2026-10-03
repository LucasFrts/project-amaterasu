# Arsenal Health Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the arsenal's tool health observable and enforced — a tool that cannot actually produce output blocks the run at preflight instead of silently emitting zero bytes for 90 executions — and fix the eight discovery tools that are currently dead.

**Architecture:** A declarative `health:` contract per entry in `arsenal/tools.yaml`; pure verdict logic in a new `arsenal/health.py` (no docker, no network, no registry I/O); a preflight hard gate in a new `agent/arsenal_health.py` called by the orchestrator right after `ensure_container`; a runtime degrade alarm in the existing `_instrument_runner` wrapper; local canary fixtures baked into the arsenal image that exercise each tool's full chain without sending a single packet to the target.

**Tech Stack:** Python 3 stdlib only (`dataclasses`, `shlex`, `re`, `json`), pytest, PyYAML (already a dependency via `arsenal/registry.py`), Docker, nginx (canary fixture only).

**Spec:** `docs/superpowers/specs/2026-10-03-arsenal-health-gate-design.md`

## Global Constraints

- **Package rooting.** This repo *is* the Python package `amaterasu`; every import is `amaterasu.<sub>`. Run pytest from INSIDE the repo (`python3 -m pytest arsenal/tests`) — the root `conftest.py` puts the parent on `sys.path`, so no `PYTHONPATH` prefix. Run `python3 -m amaterasu.…` commands from the PARENT directory.
- **No new third-party dependencies.** Standard library plus what the repo already imports.
- **Deterministic code wherever possible.** No LLM is involved anywhere in this plan. Verdict logic must be pure functions over data.
- **Injectable dependencies.** Every new function that touches docker or the network takes the executor as a keyword argument (`exec_fn`, `probe_fn`) so `--mock` and the tests stay honest. This mirrors `run_tool(…, exec_fn=None, registry=None, scope_check=None)`.
- **Telemetry must never abort the hunt.** Event emission failures are printed and swallowed (see `agent/telemetry.py:emit`). New events follow that rule.
- **Fail-closed stays fail-closed.** Nothing in this plan may weaken the three existing safety layers (pre-dispatch scope gate, ROE prompt prefix, post-PoC scope audit) or the bare-IP guard in `run_tool`.
- **Commit hygiene.** Stage only the exact paths each task names. Never `git add -A` — the working tree carries unrelated untracked directories (`chaturbate.com/`, `trip.com/`, `scratch/`, `dsh-integration/`) that must not enter a commit.
- **Egress tiers are the only IP cover.** The host runs no VPN. `proxy` = rotating VPNGate pool, `direct` = ProtonVPN WireGuard, `off`/HOST_EXEC = the operator's real IP.

### Deliberate deviation from the spec

The spec's §4.1 mentions a `recon_dispatch` stage-table *fallback* for mapping phases to required tools when a tool has no `health:` block. **Dropped, by YAGNI:** a tool with no contract has nothing that can be checked, so it can never block, so the fallback mapping would have no consumer. `health.required_for` is the single source. A tool with no contract is still reported by the existing `which` sweep in `doctor()`. Task 2's test asserts this explicitly.

---

### Task 1: Pure verdict logic

**Files:**
- Create: `arsenal/health.py`
- Test: `arsenal/tests/test_health.py`

**Interfaces:**
- Consumes: nothing (first task). `ToolResult` is read structurally via `getattr`, so the tests can pass any object with the same attribute names; the real one is `arsenal/runner.py:ToolResult` with fields `tool, target, command, exit_code, stdout, stderr, duration_s, output_files, scope_ok, ran`.
- Produces: `REASONS` tuple, `Verdict(tool, ok, reason, detail)` frozen dataclass with a `.degraded` property, `health_contract(tool, which) -> dict | None`, `check_output(tool, result, *, contract) -> Verdict`.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_health.py`. Every case is built from the real numbers recorded in `targets/trip-focus/src.trip.com/events.jsonl`, so the suite is a regression test against the actual outage.

```python
"""check_output must name each of the five failure modes observed in the
DeepSeek-harness runs. The numbers in these fixtures are real: they come from
targets/trip-focus/src.trip.com/events.jsonl (nuclei 90x 0 bytes in ~10s,
gowitness 90x exit 127, gau 71x 0 bytes, leaklens 71x '[]', ffuf exit 124)."""
from dataclasses import dataclass, field

from amaterasu.arsenal.health import REASONS, Verdict, check_output, health_contract


@dataclass
class FakeResult:
    tool: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    ran: bool = True
    scope_ok: bool = True
    target: str | None = "https://www.trip.com"
    command: str = ""
    output_files: list = field(default_factory=list)


NUCLEI = {
    "name": "nuclei",
    "invoke": "nuclei -u {target} -severity critical,high,medium -silent",
    "health": {
        "net_class": "proxied",
        "degrade_policy": "block",
        "required_for": ["fingerprint", "triage"],
        "canary": {"net": "local",
                   "cmd": "nuclei -u http://127.0.0.1:9901 -silent -timeout 5",
                   "expect": {"min_bytes": 1, "must_match": "git|config",
                              "format": "lines"}},
        "runtime": {"expect": {"min_duration_ms": 25000, "format": "lines"}},
    },
}
GAU = {
    "name": "gau",
    "invoke": "gau {target} --providers wayback,commoncrawl,otx --threads 5",
    "health": {
        "net_class": "third-party-passive",
        "degrade_policy": "block",
        "required_for": ["recon"],
        "canary": {"net": "tier",
                   "cmd": "gau example.com --providers wayback --threads 2",
                   "expect": {"min_bytes": 50, "format": "lines"}},
        "runtime": {"expect": {"min_bytes": 1, "format": "lines"}},
    },
}
LEAKLENS = {
    "name": "leaklens",
    "invoke": "leaklens scan {target} --crawl --js-intel --format json",
    "health": {
        "net_class": "proxied",
        "degrade_policy": "block",
        "required_for": ["fingerprint"],
        "canary": {"net": "local",
                   "cmd": "leaklens scan http://127.0.0.1:9901 --crawl --js-intel "
                          "--format json --output :memory: --no-update-check",
                   "expect": {"format": "json", "must_match": "CANARY_SECRET"}},
        "runtime": {"expect": {"format": "json"}},
    },
}
NO_CONTRACT = {"name": "arjun", "invoke": "arjun -u {target}"}


def test_reasons_is_a_closed_set():
    assert REASONS == ("binary_missing", "timeout", "empty_output",
                       "bad_format", "impossible_speed", "probe_error")


def test_nuclei_zero_output_in_ten_seconds_is_impossible_speed():
    # exit 0, no stdout, 10.393s over critical+high => templates absent.
    res = FakeResult("nuclei", 0, stdout="", duration_s=10.393)
    v = check_output(NUCLEI, res, contract="runtime")
    assert v.degraded and v.reason == "impossible_speed"
    assert "10393" in v.detail


def test_gowitness_exit_127_is_binary_missing():
    res = FakeResult("gowitness", 127, stdout="", duration_s=0.058)
    v = check_output({"name": "gowitness", "invoke": "gowitness scan single"},
                     res, contract="runtime")
    assert v.degraded and v.reason == "binary_missing"


def test_ffuf_exit_124_is_timeout():
    res = FakeResult("ffuf", 124, stdout="", duration_s=180.102)
    v = check_output({"name": "ffuf", "invoke": "ffuf -u {target}/FUZZ"},
                     res, contract="runtime")
    assert v.degraded and v.reason == "timeout"


def test_gau_zero_bytes_is_empty_output():
    res = FakeResult("gau", 0, stdout="", duration_s=36.1)
    v = check_output(GAU, res, contract="runtime")
    assert v.degraded and v.reason == "empty_output"


def test_leaklens_empty_json_fails_the_canary_but_not_the_runtime_contract():
    # '[]' is valid JSON and a legitimate runtime answer (no secrets found);
    # only the canary, which runs against a fixture with a PLANTED secret,
    # may call it degraded. This split is why canary/runtime are separate.
    res = FakeResult("leaklens", 0, stdout="[]", duration_s=44.3)
    assert check_output(LEAKLENS, res, contract="runtime").ok
    v = check_output(LEAKLENS, res, contract="canary")
    assert v.degraded and v.reason == "bad_format"
    assert "CANARY_SECRET" in v.detail


def test_non_json_where_json_expected_is_bad_format():
    res = FakeResult("leaklens", 0, stdout="warning: no browser\n", duration_s=2.0)
    v = check_output(LEAKLENS, res, contract="runtime")
    assert v.degraded and v.reason == "bad_format"


def test_healthy_run_is_ok():
    res = FakeResult("nuclei", 0, stdout="[cve-2024-1234] http://x\n",
                     duration_s=48.0)
    assert check_output(NUCLEI, res, contract="runtime").ok


def test_tool_without_a_health_block_is_never_degraded():
    res = FakeResult("arjun", 0, stdout="", duration_s=0.1)
    assert check_output(NO_CONTRACT, res, contract="runtime").ok
    assert health_contract(NO_CONTRACT, "runtime") is None


def test_a_gated_out_result_is_not_a_health_signal():
    # scope/confirm/egress refusals set ran=False with exit 125/126. A tool that
    # never executed says nothing about its own health.
    res = FakeResult("gau", 126, stdout="", duration_s=0.0, ran=False)
    assert check_output(GAU, res, contract="runtime").ok


def test_unknown_contract_name_raises():
    import pytest
    with pytest.raises(ValueError):
        health_contract(NUCLEI, "nonsense")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_health.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.arsenal.health'`

- [ ] **Step 3: Write minimal implementation**

Create `arsenal/health.py`:

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_health.py -v`
Expected: PASS, 11 tests

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add arsenal/health.py arsenal/tests/test_health.py
git commit -m "feat(arsenal): pure tool-health verdict logic

check_output names the five failure modes observed in the DeepSeek-harness
runs: binary_missing (gowitness exit 127), timeout (ffuf 124), empty_output
(gau 0 bytes), bad_format (leaklens non-json), impossible_speed (nuclei 0
bytes in 10s = templates absent). Separate canary/runtime contracts so a
fast local probe and a real invoke can be judged by different bars.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 2: Phase requirement mapping and the health report

**Files:**
- Modify: `arsenal/health.py`
- Test: `arsenal/tests/test_health_report.py`

**Interfaces:**
- Consumes: `Verdict` and `REASONS` from Task 1.
- Produces: `required_tools(tools, phases) -> set[str]`, `FIX_HINTS: dict[str, str]`, `fix_hint(verdict) -> str`, `HealthReport(verdicts)` with `.degraded`, `.ok`, `.blocking(required)` and `.lines()`.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_health_report.py`:

```python
"""required_tools decides WHAT can abort a run; HealthReport decides what the
operator reads when it does."""
from amaterasu.arsenal.health import (HealthReport, Verdict, fix_hint,
                                      required_tools)

NUCLEI = {"name": "nuclei", "invoke": "nuclei -u {target}",
          "health": {"degrade_policy": "block",
                     "required_for": ["fingerprint", "triage"]}}
GAU = {"name": "gau", "invoke": "gau {target}",
       "health": {"degrade_policy": "block", "required_for": ["recon"]}}
DORK = {"name": "google-dork", "invoke": "python3 /x/google_dork.py {target}",
        "health": {"degrade_policy": "warn", "required_for": ["recon"]}}
ARJUN = {"name": "arjun", "invoke": "arjun -u {target}"}
TOOLS = [NUCLEI, GAU, DORK, ARJUN]


def test_only_block_policy_tools_in_the_requested_phases_are_required():
    assert required_tools(TOOLS, ["recon"]) == {"gau"}
    assert required_tools(TOOLS, ["fingerprint"]) == {"nuclei"}
    assert required_tools(TOOLS, ["recon", "triage"]) == {"gau", "nuclei"}


def test_warn_policy_never_required():
    assert "google-dork" not in required_tools(TOOLS, ["recon"])


def test_tool_without_a_health_block_is_never_required():
    # Deliberate deviation from the spec's stage-table fallback: a tool with no
    # contract has nothing checkable, so it can never block. doctor()'s `which`
    # sweep still reports it as missing.
    assert "arjun" not in required_tools(TOOLS, ["recon", "fingerprint", "triage"])


def test_phases_outside_the_request_do_not_pull_tools_in():
    assert required_tools(TOOLS, ["hunt"]) == set()
    assert required_tools(TOOLS, []) == set()


def test_blocking_is_the_intersection_of_degraded_and_required():
    report = HealthReport((Verdict("nuclei", False, "impossible_speed", "10393ms"),
                           Verdict("google-dork", False, "empty_output", "0 bytes"),
                           Verdict("gau", True)))
    assert report.ok is False
    assert {v.tool for v in report.degraded} == {"nuclei", "google-dork"}
    assert {v.tool for v in report.blocking({"nuclei", "gau"})} == {"nuclei"}


def test_an_all_ok_report_is_ok_and_blocks_nothing():
    report = HealthReport((Verdict("gau", True), Verdict("nuclei", True)))
    assert report.ok is True
    assert report.blocking({"gau", "nuclei"}) == ()


def test_fix_hint_is_actionable_per_reason():
    assert "update-templates" in fix_hint(Verdict("nuclei", False, "impossible_speed"))
    assert "Dockerfile" in fix_hint(Verdict("gowitness", False, "binary_missing"))
    assert fix_hint(Verdict("x", True)) == ""


def test_lines_name_the_tool_reason_and_fix():
    report = HealthReport((Verdict("gowitness", False, "binary_missing", "exit 127"),))
    text = "\n".join(report.lines())
    assert "gowitness" in text and "binary_missing" in text and "exit 127" in text
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_health_report.py -v`
Expected: FAIL — `ImportError: cannot import name 'required_tools'`

- [ ] **Step 3: Write minimal implementation**

Append to `arsenal/health.py`:

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_health.py arsenal/tests/test_health_report.py -v`
Expected: PASS, 19 tests

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add arsenal/health.py arsenal/tests/test_health_report.py
git commit -m "feat(arsenal): phase requirement mapping + health report

required_tools intersects health.required_for with the requested phases so a
dead tool only aborts a run that actually needs it. HealthReport.lines() is a
pure report builder (same shape as _doctor_lines) and every reason carries an
actionable fix hint.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 3: Canary probes and `doctor --probe`

**Files:**
- Modify: `arsenal/health.py`, `arsenal/runner.py:371-402` (`_doctor_lines`, `doctor`), `arsenal/runner.py:403-430` (`main` argparse)
- Test: `arsenal/tests/test_health_probe.py`

**Interfaces:**
- Consumes: `Verdict`, `check_output`, `HealthReport`, `required_tools` from Tasks 1–2; `ToolResult`, `CONTAINER`, `SCAN_CONTAINER`, `HOST_EXEC`, `_default_exec` from `arsenal/runner.py`.
- Produces: `health.probe_plan(tool) -> tuple[list[str], str, str] | None` returning `(argv, canary_net, net_class)`; `runner.probe_tool(tool, *, exec_fn, egress) -> ToolResult`; `runner.probe_all(tools, *, exec_fn, egress) -> HealthReport`; `doctor(probe: bool = False)`; CLI `arsenal doctor --probe`.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_health_probe.py`:

```python
"""The probe is the whole point: a capability check, not `which`. These tests
pin WHERE each canary runs (container + proxy env), because getting that wrong
is how gau came back empty and naabu never resolved a hostname."""
from amaterasu.arsenal import runner
from amaterasu.arsenal.config import CONTAINER, SCAN_CONTAINER
from amaterasu.arsenal.health import probe_plan

NUCLEI = {"name": "nuclei", "invoke": "nuclei -u {target} -silent",
          "health": {"net_class": "proxied", "degrade_policy": "block",
                     "required_for": ["fingerprint"],
                     "canary": {"net": "local",
                                "cmd": "nuclei -u http://127.0.0.1:9901 -silent",
                                "expect": {"min_bytes": 1, "must_match": "git"}}}}
GAU = {"name": "gau", "invoke": "gau {target}",
       "health": {"net_class": "third-party-passive", "degrade_policy": "block",
                  "required_for": ["recon"],
                  "canary": {"net": "tier",
                             "cmd": "gau example.com --providers wayback",
                             "expect": {"min_bytes": 50}}}}
NAABU = {"name": "naabu", "invoke": "naabu -host {target} -silent",
         "raw_syn": True,
         "health": {"net_class": "tcp-raw", "degrade_policy": "block",
                    "required_for": ["triage"],
                    "canary": {"net": "tier",
                               "cmd": "naabu -host localhost -p 9901 -silent",
                               "expect": {"min_bytes": 1}}}}
NO_CANARY = {"name": "arjun", "invoke": "arjun -u {target}"}


def test_probe_plan_returns_argv_and_both_network_axes():
    argv, canary_net, net_class = probe_plan(NUCLEI)
    assert argv[:3] == ["nuclei", "-u", "http://127.0.0.1:9901"]
    assert canary_net == "local"
    assert net_class == "proxied"


def test_probe_plan_defaults_canary_net_to_local():
    tool = {"name": "x", "invoke": "x", "health": {"canary": {"cmd": "x --v"}}}
    _, canary_net, net_class = probe_plan(tool)
    assert canary_net == "local" and net_class == "proxied"


def test_probe_plan_is_none_without_a_canary():
    assert probe_plan(NO_CANARY) is None


def test_local_canary_runs_in_the_main_container_with_no_proxy_env():
    seen = {}

    def fake_exec(argv, *, container=None, env=None, timeout=None):
        seen.update(argv=argv, container=container, env=env, timeout=timeout)
        return 0, "[exposed-git] http://127.0.0.1:9901/.git/config\n", ""

    res = runner.probe_tool(NUCLEI, exec_fn=fake_exec, egress="proxy")
    # Loopback never leaves the host: no tunnel, no proxy env, main container.
    assert seen["container"] == CONTAINER
    assert seen["env"] == {}
    assert res.ran is True and res.exit_code == 0


def test_tier_canary_for_a_tcp_raw_tool_runs_in_the_scan_container():
    seen = {}

    def fake_exec(argv, *, container=None, env=None, timeout=None):
        seen.update(container=container, env=env)
        return 0, "localhost:9901\n", ""

    runner.probe_tool(NAABU, exec_fn=fake_exec, egress="proxy")
    # tcp-raw cannot traverse an HTTP proxy -> ProtonVPN scan container.
    assert seen["container"] == SCAN_CONTAINER
    assert seen["env"] == {}


def test_tier_canary_for_a_third_party_passive_tool_runs_on_the_host():
    seen = {}

    def fake_exec(argv, *, container=None, env=None, timeout=None):
        seen.update(container=container, env=env)
        return 0, "x" * 80, ""

    runner.probe_tool(GAU, exec_fn=fake_exec, egress="proxy")
    # Real IP, by operator decision: the archive providers refuse the VPNGate
    # pool, and the main container is firewalled to haproxy only.
    assert seen["container"] == runner.HOST_EXEC
    assert seen["env"] == {}


def test_probe_is_bounded():
    seen = {}

    def fake_exec(argv, *, container=None, env=None, timeout=None):
        seen["timeout"] = timeout
        return 0, "[exposed-git] x", ""

    runner.probe_tool(NUCLEI, exec_fn=fake_exec, egress="proxy")
    assert seen["timeout"] == runner.PROBE_TIMEOUT_S == 10


def test_a_raising_exec_becomes_probe_error_not_a_crash():
    def boom(argv, *, container=None, env=None, timeout=None):
        raise OSError("docker daemon gone")

    report = runner.probe_all([NUCLEI], exec_fn=boom, egress="proxy")
    assert report.ok is False
    assert report.degraded[0].reason == "probe_error"
    assert "docker daemon gone" in report.degraded[0].detail


def test_probe_all_judges_each_canary_and_skips_tools_without_one():
    def fake_exec(argv, *, container=None, env=None, timeout=None):
        if argv[0] == "nuclei":
            return 0, "[exposed-git] http://127.0.0.1:9901/.git/config\n", ""
        return 0, "", ""        # gau: zero bytes, the real failure

    report = runner.probe_all([NUCLEI, GAU, NO_CANARY],
                              exec_fn=fake_exec, egress="proxy")
    assert [v.tool for v in report.verdicts] == ["nuclei", "gau"]
    assert {v.tool for v in report.degraded} == {"gau"}
    assert report.degraded[0].reason == "empty_output"


def test_doctor_lines_include_the_probe_report_when_probing():
    lines = runner._doctor_lines(
        main_up=True, scan_up=True, missing=[], browser="browser: ok",
        health_lines=["arsenal health: 1/2 probed tools DEGRADED",
                      "  gau: empty_output — 0 bytes < min_bytes 50"])
    text = "\n".join(lines)
    assert "gau: empty_output" in text


def test_doctor_lines_without_probing_are_unchanged():
    lines = runner._doctor_lines(main_up=True, scan_up=True, missing=["x"],
                                 browser="browser: ok")
    assert lines[-1] == "browser: ok"
    assert not any("arsenal health" in ln for ln in lines)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_health_probe.py -v`
Expected: FAIL — `ImportError: cannot import name 'probe_plan'`

- [ ] **Step 3: Write minimal implementation**

Append to `arsenal/health.py`:

```python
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
```

In `arsenal/runner.py`, add near the top (after `HOST_EXEC` at line 106):

```python
PROBE_TIMEOUT_S = 10     # per-canary cap: ~20 local probes => ~1-2min preflight
```

Add `probe_tool` / `probe_all` before `_doctor_lines`:

```python
def _probe_container(canary_net: str, net_class: str, egress: str) -> tuple[str, dict]:
    """(container, env) for one canary. Pure — no docker calls.

    local        -> main container, no proxy env: 127.0.0.1:9901 is the fixture
                    inside that same container, and loopback never leaves the host.
    tier+tcp-raw -> the Proton scan container: a SYN scan cannot traverse an HTTP
                    proxy, and the main container is firewalled to haproxy only.
    tier+3p-pass -> HOST_EXEC: the archive providers (wayback/commoncrawl/crt.sh)
                    refuse the rotating VPNGate pool, so this path egresses the
                    operator's REAL IP by explicit decision (see the spec's
                    accepted risk). Only gau and crt.sh ride it.
    tier+proxied -> whatever the run's tier already does for that tool.
    """
    from amaterasu.arsenal.egress.config import PROXY_URL
    if canary_net == "local":
        return CONTAINER, {}
    if net_class == "tcp-raw":
        return SCAN_CONTAINER, {}
    if net_class == "third-party-passive":
        return HOST_EXEC, {}
    if egress == "direct":
        return SCAN_CONTAINER, {}
    if egress == "proxy":
        return CONTAINER, {"HTTP_PROXY": PROXY_URL, "HTTPS_PROXY": PROXY_URL,
                           "ALL_PROXY": PROXY_URL}
    return CONTAINER, {}


def probe_tool(tool: dict, *, exec_fn=None, egress: str = "off") -> ToolResult:
    """Run one tool's canary. Never raises: an exec failure comes back as a
    ToolResult with exit 1 and the exception text in stderr, which
    probe_all turns into a probe_error verdict."""
    from amaterasu.arsenal.health import probe_plan
    plan = probe_plan(tool)
    if plan is None:
        raise ValueError(f"{tool.get('name')} declares no canary")
    argv, canary_net, net_class = plan
    container, env = _probe_container(canary_net, net_class, egress)
    exec_fn = exec_fn or _default_exec
    start = time.monotonic()
    try:
        exit_code, out, err = exec_fn(argv, container=container, env=env,
                                      timeout=PROBE_TIMEOUT_S)
    except Exception as exc:                      # noqa: BLE001 - probe must not crash
        return ToolResult(tool["name"], None, " ".join(argv), 1,
                          stderr=f"probe failed: {exc}",
                          duration_s=round(time.monotonic() - start, 3),
                          scope_ok=True, ran=False)
    return ToolResult(tool["name"], None, " ".join(argv), exit_code,
                      stdout=out, stderr=err,
                      duration_s=round(time.monotonic() - start, 3),
                      scope_ok=True, ran=True)


def probe_all(tools: list[dict], *, exec_fn=None, egress: str = "off"):
    """Probe every tool that declares a canary; tools without one are skipped
    (they are still covered by doctor()'s `which` sweep)."""
    from amaterasu.arsenal.health import HealthReport, Verdict, check_output, probe_plan
    verdicts = []
    for tool in tools or []:
        if probe_plan(tool) is None:
            continue
        res = probe_tool(tool, exec_fn=exec_fn, egress=egress)
        if not res.ran:
            verdicts.append(Verdict(tool["name"], False, "probe_error", res.stderr))
            continue
        verdicts.append(check_output(tool, res, contract="canary"))
    return HealthReport(tuple(verdicts))
```

Change `_doctor_lines` and `doctor` (currently `arsenal/runner.py:371-402`):

```python
def _doctor_lines(*, main_up: bool, scan_up: bool, missing: list, browser: str,
                  health_lines: list[str] | None = None) -> list[str]:
    """Pure report builder. `scan_up` is the --egress direct scan container; it is
    reported so a broken direct tier can't hide behind a healthy mode-off container.
    `health_lines` is HealthReport.lines() when --probe was requested — a tool can
    be present (`which` passes) and still incapable (nuclei without templates)."""
    lines = [f"container {CONTAINER}: {'UP' if main_up else 'DOWN'}"]
    if not main_up:
        lines.append("  -> build/run amaterasu-arsenal (see amaterasu/arsenal/docker/)")
        return lines
    lines.append(f"container {SCAN_CONTAINER} (--egress direct): {'UP' if scan_up else 'DOWN'}")
    if not scan_up:
        lines.append("  -> only needed for --egress direct; bring up via egress-up.sh "
                     "(needs a healthy proton-egress)")
    lines.append(f"registry tools missing in container: {missing or 'none'}")
    lines.append(browser)
    lines.extend(health_lines or [])
    return lines


def doctor(probe: bool = False) -> int:
    up = ensure_container("off")
    tools = load_registry()
    missing = []
    if up:
        for t in tools:
            if t.get("engine") in ("kali", "extra"):
                r = subprocess.run(["docker", "exec", CONTAINER, *doctor_check_cmd(t)],
                                   capture_output=True, text=True)
                if r.returncode != 0:
                    missing.append(t["name"])
    health_lines = None
    report_ok = True
    if probe and up:
        report = probe_all(tools, egress=resolve_egress(None))
        health_lines = report.lines()
        report_ok = report.ok
    for ln in _doctor_lines(main_up=up, scan_up=_scan_container_running(),
                            missing=missing, browser=agent_browser_status(),
                            health_lines=health_lines):
        print(ln)
    return 0 if (up and report_ok) else 1
```

In `main`, replace `sub.add_parser("doctor")` with:

```python
    dr = sub.add_parser("doctor")
    dr.add_argument("--probe", action="store_true",
                    help="run each tool's canary (capability check) instead of only "
                         "`which` — catches a present-but-incapable tool, e.g. nuclei "
                         "with no templates or gau blocked by its providers")
```

and the dispatch `if a.command == "doctor": return doctor()` with:

```python
    if a.command == "doctor":
        return doctor(probe=getattr(a, "probe", False))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_health_probe.py arsenal/tests/test_doctor_agent_browser.py -v`
Expected: PASS — the new 11 tests plus the existing doctor tests (the `health_lines` parameter is keyword-with-default, so existing `_doctor_lines` callers are unchanged)

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add arsenal/health.py arsenal/runner.py arsenal/tests/test_health_probe.py
git commit -m "feat(arsenal): canary probes and doctor --probe

probe_tool runs a tool's declared canary on the right network path and
probe_all judges each against the canary contract. Local canaries hit the
baked-in fixture on 127.0.0.1:9901 with no proxy env, so a capability check
sends zero packets to any target; tier canaries follow the tool's net_class
(tcp-raw -> Proton scan container, third-party-passive -> host).

A raising exec becomes a probe_error verdict, never a crash.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 4: Network-class routing in the egress planner

**Files:**
- Modify: `arsenal/egress/wrapper.py:24-55` (`plan_egress`)
- Test: `arsenal/tests/test_egress_wrapper.py` (extend the existing file)

**Interfaces:**
- Consumes: `health.net_class` from the tool card (Task 5 populates it); `EgressPlan`, `EgressError`, `SCAN_CONTAINER`, `PROXY_URL` already in the module.
- Produces: `plan_egress` honoring `net_class` — `tcp-raw` auto-routes to the scan container instead of raising, `third-party-passive` routes to `HOST_EXEC`.

**Why this task exists:** in the trip-focus run naabu `ran=True` on the proxy tier inside the main container and died with `no valid ipv4 or ipv6 targets` — a DNS failure. It got there because the card has no `raw_syn: true`, so the planner's existing raw-SYN refusal never fired. Setting the flag alone would make the planner *refuse* naabu on a `--egress proxy` run, which still means no port scan. The planner must route it, not refuse it.

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_egress_wrapper.py`:

```python
def test_tcp_raw_net_class_routes_to_the_scan_container_on_the_proxy_tier():
    # naabu/nmap send raw SYN: an HTTP proxy cannot carry it, and the main
    # container has no DNS/direct egress (this is why naabu died with
    # "no valid ipv4 or ipv6 targets" for the whole trip-focus run).
    from amaterasu.arsenal.config import SCAN_CONTAINER
    naabu = {"name": "naabu", "invoke": "naabu -host {target} -silent",
             "raw_syn": True, "health": {"net_class": "tcp-raw"}}
    plan = plan_egress(naabu, ["naabu", "-host", "x.com"], "proxy",
                       main_container="amaterasu-arsenal")
    assert plan.container == SCAN_CONTAINER
    assert plan.env == {}


def test_third_party_passive_net_class_runs_on_the_host():
    # wayback/commoncrawl/crt.sh refuse the rotating VPNGate pool, and the main
    # arsenal container is firewalled to haproxy only. Real IP, by decision.
    from amaterasu.arsenal.runner import HOST_EXEC
    gau = {"name": "gau", "invoke": "gau {target}",
           "health": {"net_class": "third-party-passive"}}
    plan = plan_egress(gau, ["gau", "x.com"], "proxy",
                       main_container="amaterasu-arsenal")
    assert plan.container == HOST_EXEC
    assert plan.env == {}


def test_raw_syn_without_a_net_class_still_refuses_on_the_proxy_tier():
    # Back-compat: a card that declares raw_syn but no health block keeps the
    # old fail-closed behavior rather than being silently re-routed.
    legacy = {"name": "masscan", "invoke": "masscan {target}", "raw_syn": True}
    with pytest.raises(EgressError):
        plan_egress(legacy, ["masscan", "x.com"], "proxy",
                    main_container="amaterasu-arsenal")


def test_proxied_net_class_is_unchanged():
    nuclei = {"name": "nuclei", "invoke": "nuclei -u {target}",
              "health": {"net_class": "proxied"}}
    plan = plan_egress(nuclei, ["nuclei", "-u", "https://x.com"], "proxy",
                       main_container="amaterasu-arsenal")
    assert plan.container == "amaterasu-arsenal"
    assert plan.env["HTTP_PROXY"]


def test_net_class_does_not_override_egress_off():
    # --egress off is the operator's explicit bare-IP debug mode; run_tool's
    # bare-IP guard owns that decision, not the planner.
    gau = {"name": "gau", "invoke": "gau {target}",
           "health": {"net_class": "third-party-passive"}}
    plan = plan_egress(gau, ["gau", "x.com"], "off",
                       main_container="amaterasu-arsenal")
    assert plan.container == "amaterasu-arsenal"
```

If `pytest` and `EgressError` are not already imported at the top of that test file, add `import pytest` and extend the existing `from amaterasu.arsenal.egress.wrapper import …` line with `EgressError`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_egress_wrapper.py -v`
Expected: FAIL — `test_tcp_raw_net_class_routes_to_the_scan_container_on_the_proxy_tier` raises `EgressError` instead of returning a plan

- [ ] **Step 3: Write minimal implementation**

In `arsenal/egress/wrapper.py`, replace the body of `plan_egress` from the `raw_syn` line through the `mode == "proxy"` block:

```python
def plan_egress(tool: dict, parts: list[str], mode: str, *,
                main_container: str) -> EgressPlan:
    if mode not in EGRESS_MODES:
        raise EgressError(f"unknown egress mode {mode!r} (default-deny)")
    raw_syn = bool(tool.get("raw_syn"))
    # The tool's declared network class (arsenal/tools.yaml `health.net_class`).
    # Absent = "proxied", the historical behavior.
    net_class = ((tool.get("health") or {}).get("net_class")) or "proxied"

    if mode == "off":
        return EgressPlan(main_container, list(parts), {})

    if mode == "direct":
        # Only amaterasu-arsenal-scan joins the Proton netns (compose
        # network_mode: container:amaterasu-proton-egress). Route ALL direct-tier
        # tools there so trusted traffic actually rides the tunnel — the main
        # arsenal container is firewalled to haproxy only and would leak/block.
        return EgressPlan(SCAN_CONTAINER, list(parts), {})

    # mode == "proxy"
    if net_class == "tcp-raw":
        # A SYN scan cannot traverse an HTTP proxy, and the main container has
        # neither DNS nor direct egress — that combination is why naabu failed
        # with "no valid ipv4 or ipv6 targets" on every attempt. Route it to the
        # Proton tier (still tunnelled, never the real IP) instead of refusing:
        # a refusal means no port scan at all, which is the status quo we are
        # fixing.
        return EgressPlan(SCAN_CONTAINER, list(parts), {})

    if net_class == "third-party-passive":
        # Archive/CT sources (wayback, commoncrawl, otx, crt.sh) refuse the
        # rotating VPNGate pool, so these tools returned zero bytes for the whole
        # run. They query THIRD PARTIES, never the target. Operator decision:
        # run them on the host, i.e. the real IP. Documented accepted risk —
        # the query carries the target domain, so a third party can associate
        # this IP with research on that target.
        from amaterasu.arsenal.runner import HOST_EXEC
        return EgressPlan(HOST_EXEC, list(parts), {})

    if raw_syn:
        raise EgressError(
            f"{tool.get('name')} sends raw SYN — cannot traverse the proxy pool; "
            "use --egress direct")
    if tool.get("ignores_proxy_env"):
        return EgressPlan(main_container, ["proxychains4", "-q", *parts], {})
    env = {"HTTP_PROXY": PROXY_URL, "HTTPS_PROXY": PROXY_URL, "ALL_PROXY": PROXY_URL}
    # Some Go tools (httpx) use a custom dialer that ignores the *_PROXY env vars and
    # need their native proxy flag instead — without it they connect direct and time
    # out (the container has no direct egress on the proxy tier). proxy_flag declares
    # that flag; env is still set, harmless for tools that do honor it.
    proxy_flag = tool.get("proxy_flag")
    if proxy_flag:
        return EgressPlan(main_container, [*parts, proxy_flag, PROXY_URL], env)
    return EgressPlan(main_container, list(parts), env)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_egress_wrapper.py arsenal/tests/test_egress_loopback.py arsenal/tests/test_host_exec_loopback.py -v`
Expected: PASS — new routing tests plus every existing egress test

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add arsenal/egress/wrapper.py arsenal/tests/test_egress_wrapper.py
git commit -m "feat(arsenal): route tools by declared network class

tcp-raw tools (naabu/nmap) now route to the Proton scan container on the proxy
tier instead of being refused -- refusing means no port scan at all, which is
why the trip-focus run never scanned a single port. third-party-passive tools
(gau, crt.sh) route to HOST_EXEC: their sources refuse the VPNGate pool and
the main container is firewalled to haproxy only. A raw_syn card with no
net_class keeps the old fail-closed refusal.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 5: Health contracts in the registry

**Files:**
- Modify: `arsenal/tools.yaml` (entries: `nuclei`, `gowitness`, `naabu`, `nmap`, `gau`, `katana`, `leaklens`, `ffuf`, `httpx-fp`, `subfinder`)
- Test: `arsenal/tests/test_health_contract_coverage.py`

**Interfaces:**
- Consumes: `health_contract`, `probe_plan`, `required_tools` from Tasks 1–3.
- Produces: populated `health:` blocks; no new Python symbols.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_health_contract_coverage.py`:

```python
"""Reachability: a contract that exists but checks nothing is worse than no
contract, because it reads as coverage. These tests make an empty contract fail
loudly, and pin the nine tools whose outage this sub-project exists to fix."""
import pytest

from amaterasu.arsenal.health import (CONTRACTS, REASONS, health_contract,
                                      probe_plan, required_tools)
from amaterasu.arsenal.registry import index_by_name, load_registry

# Dead in targets/trip-focus/src.trip.com, with the observed symptom.
MUST_HAVE_CONTRACTS = {
    "nuclei":    "0 bytes in ~10s over critical+high (templates absent)",
    "gowitness": "exit 127 (binary absent from the Kali base)",
    "naabu":     "exit 1, no valid ipv4 targets (no DNS on the proxy tier)",
    "nmap":      "never ran (depends on naabu)",
    "gau":       "0 bytes x71 (providers refuse the VPNGate pool)",
    "katana":    "<=37 bytes (no browser in the container)",
    "leaklens":  "3 bytes, 'no installed Chrome or Chromium executable'",
    "ffuf":      "6/71 non-empty, 2 timeouts",
    "httpx-fp":  "the one tool that worked — guard it against regressing",
}
VALID_NET_CLASSES = {"proxied", "tcp-raw", "third-party-passive"}
VALID_CANARY_NETS = {"local", "tier"}


@pytest.fixture(scope="module")
def tools():
    return index_by_name(load_registry())


def test_every_known_dead_tool_declares_a_contract(tools):
    for name, symptom in MUST_HAVE_CONTRACTS.items():
        assert "health" in tools[name], f"{name} has no health block ({symptom})"


@pytest.mark.parametrize("name", sorted(MUST_HAVE_CONTRACTS))
def test_contract_is_complete_and_well_formed(tools, name):
    health = tools[name]["health"]
    assert health.get("net_class") in VALID_NET_CLASSES
    assert health.get("degrade_policy") in {"block", "warn"}
    assert health.get("required_for"), f"{name}: required_for must not be empty"

    plan = probe_plan(tools[name])
    assert plan is not None, f"{name}: no canary cmd"
    argv, canary_net, _ = plan
    assert canary_net in VALID_CANARY_NETS
    assert argv, f"{name}: empty canary argv"
    assert health_contract(tools[name], "canary"), f"{name}: canary has no expect"
    assert health_contract(tools[name], "runtime"), f"{name}: runtime has no expect"


def test_local_canaries_only_target_the_fixture(tools):
    """A canary must never touch a real host. Local ones may only name
    127.0.0.1:9901 (the baked-in fixture) or localhost."""
    for name in MUST_HAVE_CONTRACTS:
        argv, canary_net, _ = probe_plan(tools[name])
        if canary_net != "local":
            continue
        joined = " ".join(argv)
        assert ("127.0.0.1:9901" in joined or "localhost" in joined), \
            f"{name}: local canary targets something other than the fixture: {joined}"


def test_tier_canaries_only_target_neutral_hosts(tools):
    """Tier canaries do leave the machine, so they may only name example.com or
    localhost — never a program's asset."""
    for name in MUST_HAVE_CONTRACTS:
        argv, canary_net, _ = probe_plan(tools[name])
        if canary_net != "tier":
            continue
        joined = " ".join(argv)
        assert ("example.com" in joined or "localhost" in joined), \
            f"{name}: tier canary targets a non-neutral host: {joined}"


def test_every_contract_in_the_registry_is_well_formed(tools):
    """Not just the nine: any tool that grows a health block must fill it in."""
    for name, tool in tools.items():
        health = tool.get("health")
        if not health:
            continue
        assert health.get("net_class") in VALID_NET_CLASSES, name
        assert health.get("degrade_policy") in {"block", "warn"}, name
        if (health.get("degrade_policy")) == "block":
            assert health.get("required_for"), name
        for which in CONTRACTS:
            if which in health:
                assert health_contract(tool, which), f"{name}.{which} has no expect"


def test_recon_fingerprint_triage_all_have_blocking_tools(tools):
    """The gate is pointless if no tool blocks the phases we actually run."""
    registry = list(tools.values())
    for phase in ("recon", "fingerprint", "triage"):
        assert required_tools(registry, [phase]), f"no blocking tool for {phase}"


def test_reasons_and_contracts_are_stable_vocabularies():
    assert set(CONTRACTS) == {"canary", "runtime"}
    assert "probe_error" in REASONS
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_health_contract_coverage.py -v`
Expected: FAIL — `AssertionError: nuclei has no health block (0 bytes in ~10s over critical+high (templates absent))`

- [ ] **Step 3: Write minimal implementation**

Edit `arsenal/tools.yaml`. For each tool below, append the `health:` block to its existing entry (keep every current key). Also apply the two invoke changes called out in the spec's §6.

`nuclei` — change the invoke's severity and add the template sets, then the contract:

```yaml
    invoke: "nuclei -u {target} -severity critical,high,medium -silent -timeout 5 -retries 1 -rate-limit 150 -no-interactsh -c 100 -bulk-size 50"
    health:
      net_class: proxied
      degrade_policy: block
      required_for: [fingerprint, triage]
      canary:
        net: local
        cmd: "nuclei -u http://127.0.0.1:9901 -severity info,low,medium,high,critical -silent -timeout 5 -no-interactsh"
        expect:
          min_bytes: 1
          must_match: "git|config|exposure"
          format: lines
      runtime:
        expect:
          min_duration_ms: 25000
          format: lines
```

`gowitness`:

```yaml
    health:
      net_class: proxied
      degrade_policy: block
      required_for: [fingerprint]
      canary:
        net: local
        cmd: "gowitness scan single --url http://127.0.0.1:9901 --screenshot-path /tmp/canary"
        expect: { min_bytes: 1, format: lines }
      runtime:
        expect: { format: lines }
```

`naabu` — also add `raw_syn: true` so a legacy consumer of that flag still sees the truth:

```yaml
    raw_syn: true
    health:
      net_class: tcp-raw
      degrade_policy: block
      required_for: [triage]
      canary:
        net: tier
        cmd: "naabu -host localhost -p 9901 -silent"
        expect: { min_bytes: 1, format: lines }
      runtime:
        expect: { format: lines }
```

`nmap`:

```yaml
    raw_syn: true
    health:
      net_class: tcp-raw
      degrade_policy: warn
      required_for: [triage]
      canary:
        net: tier
        cmd: "nmap -Pn -n -sV -p 9901 localhost"
        expect: { min_bytes: 50, must_match: "9901", format: lines }
      runtime:
        expect: { format: lines }
```

`gau`:

```yaml
    health:
      net_class: third-party-passive
      degrade_policy: block
      required_for: [recon]
      canary:
        net: tier
        cmd: "gau example.com --providers wayback --threads 2"
        expect: { min_bytes: 50, format: lines }
      runtime:
        expect: { min_bytes: 1, format: lines }
```

`katana`:

```yaml
    health:
      net_class: proxied
      degrade_policy: block
      required_for: [fingerprint]
      canary:
        net: local
        cmd: "katana -u http://127.0.0.1:9901 -silent -jc -d 2"
        expect:
          min_bytes: 1
          must_match: "canary-api|/api/"
          format: lines
      runtime:
        expect: { format: lines }
```

`leaklens`:

```yaml
    health:
      net_class: proxied
      degrade_policy: block
      required_for: [fingerprint]
      canary:
        net: local
        cmd: "leaklens scan http://127.0.0.1:9901 --crawl --js-intel --format json --output :memory: --no-update-check"
        expect: { format: json, must_match: "CANARY_SECRET" }
      runtime:
        expect: { format: json }
```

`ffuf` — raise the timeout per the spec (two exit-124s at 180s):

```yaml
    timeout: 300
    health:
      net_class: proxied
      degrade_policy: block
      required_for: [fingerprint]
      canary:
        net: local
        cmd: "ffuf -u http://127.0.0.1:9901/FUZZ -w /root/wordlists/SecLists/Discovery/Web-Content/quickhits.txt -mc 200,301,302,401,403 -t 10 -s"
        expect:
          min_bytes: 1
          must_match: "admin|git|config"
          format: lines
      runtime:
        expect: { format: lines }
```

`httpx-fp` and `subfinder` — the two tools that worked; contracts guard them against silent regression:

```yaml
    # httpx-fp
    health:
      net_class: proxied
      degrade_policy: block
      required_for: [recon, fingerprint]
      canary:
        net: local
        cmd: "httpx -u http://127.0.0.1:9901 -json -silent -title -tech-detect -status-code"
        expect: { format: json, must_match: "status_code" }
      runtime:
        expect: { format: json }

    # subfinder
    health:
      net_class: third-party-passive
      degrade_policy: warn
      required_for: [recon]
      canary:
        net: tier
        cmd: "subfinder -d example.com -silent -timeout 10 -max-time 1"
        expect: { format: lines }
      runtime:
        expect: { format: lines }
```

Note on `subfinder`: `degrade_policy: warn`, not `block`. Its passive sources are key-gated and a keyless run legitimately returns little (see the known `project_recon_passive_keys_gap` issue). Blocking on it would abort healthy runs; the warning keeps it visible without that.

Note on the ffuf second pass (`raft-medium-directories` on 401/403 hosts) from the spec's §6: that is a *dispatch* change in `agent/fingerprint.py`, not a registry change, and it belongs to SP-B's surface-depth work. This task only raises the timeout and adds the contract. Flagged here so the omission is deliberate, not forgotten.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_health_contract_coverage.py arsenal/tests/test_audit.py arsenal/tests/test_parsers.py -v`
Expected: PASS — the coverage suite plus the existing registry tests (confirming the new keys do not break registry loading or the audit)

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add arsenal/tools.yaml arsenal/tests/test_health_contract_coverage.py
git commit -m "feat(arsenal): health contracts for the nine measured tools

One contract per tool whose outage this sub-project fixes, plus httpx-fp and
subfinder (which worked) to guard against regression. nuclei gains medium
severity -- the real leads in the trip-focus run were actuator/heapdump
exposures, which critical+high never matched -- and ffuf's cap goes 180s to
300s after two exit-124s.

The coverage test refuses an empty contract and refuses a canary that names
anything but the local fixture or a neutral host.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 6: The preflight gate and its orchestrator wiring

**Files:**
- Create: `agent/arsenal_health.py`
- Modify: `agent/orchestrator.py:2325-2335` (after `ensure_container`), `agent/orchestrator.py` `_build_parser` (new `--allow-degraded` flag)
- Test: `agent/tests/test_arsenal_health.py`

**Interfaces:**
- Consumes: `arsenal.health.required_tools`, `arsenal.health.HealthReport`, `arsenal.runner.probe_all`.
- Produces: `GateResult(ok, report, blocked, lines)` frozen dataclass; `preflight_arsenal(phases, egress, *, probe_fn=None, registry=None, allow_degraded=False) -> GateResult`; `disabled_tools(gate) -> set[str]`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_arsenal_health.py`:

```python
"""The gate decides abort-vs-continue and nothing else. probe_fn is injected,
so no docker and no network are involved here."""
from amaterasu.agent.arsenal_health import (GateResult, disabled_tools,
                                            preflight_arsenal)
from amaterasu.arsenal.health import HealthReport, Verdict

NUCLEI = {"name": "nuclei", "invoke": "nuclei -u {target}",
          "health": {"net_class": "proxied", "degrade_policy": "block",
                     "required_for": ["fingerprint"],
                     "canary": {"net": "local", "cmd": "nuclei -u http://127.0.0.1:9901",
                                "expect": {"min_bytes": 1}}}}
GAU = {"name": "gau", "invoke": "gau {target}",
       "health": {"net_class": "third-party-passive", "degrade_policy": "block",
                  "required_for": ["recon"],
                  "canary": {"net": "tier", "cmd": "gau example.com",
                             "expect": {"min_bytes": 50}}}}
REGISTRY = [NUCLEI, GAU]


def _report(*verdicts):
    return lambda tools, egress: HealthReport(tuple(verdicts))


def test_a_healthy_probe_opens_the_gate():
    gate = preflight_arsenal(["recon"], "proxy", registry=REGISTRY,
                             probe_fn=_report(Verdict("gau", True)))
    assert isinstance(gate, GateResult)
    assert gate.ok is True and gate.blocked == ()
    assert disabled_tools(gate) == set()


def test_a_degraded_required_tool_closes_the_gate():
    gate = preflight_arsenal(
        ["recon"], "proxy", registry=REGISTRY,
        probe_fn=_report(Verdict("gau", False, "empty_output", "0 bytes < 50")))
    assert gate.ok is False
    assert [v.tool for v in gate.blocked] == ["gau"]
    text = "\n".join(gate.lines)
    assert "gau" in text and "empty_output" in text
    assert "--allow-degraded" in text          # tells the operator the way past


def test_a_degraded_tool_outside_the_requested_phases_does_not_abort():
    # nuclei is fingerprint-only; a recon-only run must not be blocked by it.
    gate = preflight_arsenal(
        ["recon"], "proxy", registry=REGISTRY,
        probe_fn=_report(Verdict("gau", True),
                         Verdict("nuclei", False, "impossible_speed", "10393ms")))
    assert gate.ok is True
    assert gate.blocked == ()
    # ...but it is still disabled, so the run never retries it 90 times.
    assert disabled_tools(gate) == {"nuclei"}


def test_allow_degraded_continues_and_pre_disables_the_dead_tools():
    gate = preflight_arsenal(
        ["recon"], "proxy", registry=REGISTRY, allow_degraded=True,
        probe_fn=_report(Verdict("gau", False, "empty_output", "0 bytes")))
    assert gate.ok is True
    assert [v.tool for v in gate.blocked] == ["gau"]      # still reported
    assert disabled_tools(gate) == {"gau"}                # and disabled from t=0
    assert "continuing anyway" in "\n".join(gate.lines)


def test_a_probe_that_raises_becomes_a_closed_gate_not_a_crash():
    def boom(tools, egress):
        raise OSError("docker daemon gone")

    gate = preflight_arsenal(["recon"], "proxy", registry=REGISTRY, probe_fn=boom)
    assert gate.ok is False
    assert [v.reason for v in gate.blocked] == ["probe_error"]
    assert "docker daemon gone" in "\n".join(gate.lines)


def test_no_phases_means_nothing_to_block():
    gate = preflight_arsenal([], "proxy", registry=REGISTRY,
                             probe_fn=_report(Verdict("gau", False, "empty_output")))
    assert gate.ok is True
    assert disabled_tools(gate) == {"gau"}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_arsenal_health.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.arsenal_health'`

- [ ] **Step 3: Write minimal implementation**

Create `agent/arsenal_health.py`:

```python
"""The preflight arsenal gate: refuse to start a run whose discovery tools
cannot actually produce anything.

Why this exists: `arsenal doctor` has always been able to spot a missing tool,
but nothing called it, and its check was `which` — which passes for a nuclei
whose templates are absent. The trip-focus run therefore spent 7.4 hours and
$5.59 with six of eight discovery tools emitting zero bytes, and the hunter
guessing paths because it had no surface. One probe pass costs 1-2 minutes.

This module owns exactly one decision: abort or continue. It does no
networking of its own — `probe_fn` is injected, so the gate is unit-testable
with fakes and `--mock` stays honest."""
from __future__ import annotations

from dataclasses import dataclass, field

from amaterasu.arsenal.health import HealthReport, Verdict, fix_hint, required_tools


@dataclass(frozen=True)
class GateResult:
    ok: bool
    report: HealthReport
    blocked: tuple = ()
    lines: list = field(default_factory=list)


def _probe(tools, egress):
    from amaterasu.arsenal.runner import probe_all
    return probe_all(tools, egress=egress)


def preflight_arsenal(phases, egress: str, *, probe_fn=None, registry=None,
                      allow_degraded: bool = False) -> GateResult:
    """Probe every tool that declares a canary; close the gate when a tool the
    requested phases REQUIRE is degraded."""
    if registry is None:
        from amaterasu.arsenal.registry import load_registry
        registry = load_registry()
    probe_fn = probe_fn or _probe

    try:
        report = probe_fn(registry, egress)
    except Exception as exc:                      # noqa: BLE001 - never crash a run here
        verdict = Verdict("arsenal", False, "probe_error", str(exc))
        report = HealthReport((verdict,))
        return GateResult(False, report, (verdict,),
                          [f"arsenal health gate: probe failed — {exc}",
                           f"  -> {fix_hint(verdict)}"])

    required = required_tools(registry, phases)
    blocked = report.blocking(required)
    lines = list(report.lines())

    if not blocked:
        return GateResult(True, report, (), lines)

    lines.append("arsenal health gate: these tools are REQUIRED by phases "
                 f"{sorted(set(phases))} and cannot produce output:")
    for v in blocked:
        lines.append(f"  {v.tool}: {v.reason} — {v.detail}")
        lines.append(f"    -> {fix_hint(v)}")
    if allow_degraded:
        lines.append("--allow-degraded given: continuing anyway, with those "
                     "tools disabled for the whole run.")
        return GateResult(True, report, blocked, lines)
    lines.append("Run aborted. Fix the tools above, or pass --allow-degraded to "
                 "hunt without them (the surface will be thinner).")
    return GateResult(False, report, blocked, lines)


def disabled_tools(gate: GateResult) -> set[str]:
    """Every degraded tool, blocking or not. A dead tool is never worth
    retrying: in trip-focus, 322 executions of four dead tools burned about an
    hour of wall time and produced nothing."""
    return {v.tool for v in gate.report.degraded}
```

In `agent/orchestrator.py`, extend the container block (currently lines 2325-2335):

```python
        if container_required(args.egress, args.target_base):
            if not ensure_container(args.egress):
                print("orchestrator: arsenal container is DOWN and could not be started. "
                      "Build/run it (see amaterasu/arsenal/docker/) then retry.")
                return 3
            # The container being UP says nothing about whether its tools can
            # produce output (nuclei without templates exits 0 with zero bytes).
            # Probe capability before spending a run on a blind pipeline.
            from amaterasu.agent.arsenal_health import (disabled_tools,
                                                        preflight_arsenal)
            gate = preflight_arsenal(phases, args.egress,
                                     allow_degraded=args.allow_degraded)
            for ln in gate.lines:
                print(ln)
            elog.subsystem("arsenal_health", phases=",".join(phases),
                           probed=len(gate.report.verdicts),
                           degraded=len(gate.report.degraded),
                           blocked=",".join(v.tool for v in gate.blocked),
                           gate_ok=gate.ok)
            if not gate.ok:
                return 4
            dead_tools = disabled_tools(gate)
        else:
            print("orchestrator: loopback target with egress off — tools run on the "
                  "HOST (HOST_EXEC); arsenal container not required.")
            dead_tools = set()
```

Two details for the implementer:
- `phases` is the already-parsed phase list used elsewhere in `run()`; use that exact variable rather than re-splitting `args.phases`. If it is not yet in scope at this point in the function, parse it with the same helper `run()` already uses and move the gate call to just after that parse.
- `elog` must already be constructed at this point. If it is not, emit the `subsystem` event immediately after `elog` is created, keeping the printed lines and the `return 4` where they are.

Add the flag in `_build_parser`, next to `--burp`:

```python
    p.add_argument("--allow-degraded", action="store_true",
                   help="start the run even when a tool the requested phases need "
                        "failed its health probe. The dead tools are disabled for "
                        "the whole run and the surface will be thinner — the gate "
                        "prints exactly what will be missing.")
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_arsenal_health.py -v && python3 -m pytest agent/tests/test_orchestrator_cli.py agent/tests/test_orchestrator.py -v`
Expected: PASS for the new suite. For the orchestrator suites: PASS. If a test constructs `args` without `allow_degraded`, the `getattr(args, "allow_degraded", False)` form is the fix — apply it rather than editing the test's intent.

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/arsenal_health.py agent/tests/test_arsenal_health.py agent/orchestrator.py
git commit -m "feat(agent): preflight arsenal health gate

A run whose required discovery tools cannot produce output now aborts in the
first minutes instead of spending hours blind. The gate owns only the
abort-vs-continue decision; probe_fn is injected so no docker is touched in
tests. A degraded tool outside the requested phases does not abort but is
still disabled, so it is never retried. --allow-degraded continues and prints
exactly what will be missing.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 7: Runtime degrade alarm

**Files:**
- Modify: `agent/orchestrator.py:560-617` (`_instrument_runner`), and its call site in `run()`
- Test: `agent/tests/test_runtime_degrade.py`

**Interfaces:**
- Consumes: `arsenal.health.check_output`, `GateResult`/`disabled_tools` from Task 6.
- Produces: `_instrument_runner(runner_fn, elog, evidence_dir, *, registry=None, disabled=None)` — same positional signature as today plus two keyword-only arguments; emits `tool_degraded` events and mutates the shared `disabled` set.

**Why `_instrument_runner` is the right seam:** it already wraps every deterministic-phase tool call, already has `elog`, and is applied in `run()` before any phase sees the runner. No phase code changes.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_runtime_degrade.py`:

```python
"""A tool that violates its runtime contract is reported once and never run
again in that run. In trip-focus, four dead tools were retried 322 times."""
from dataclasses import dataclass, field

from amaterasu.agent.orchestrator import _instrument_runner


@dataclass
class FakeResult:
    tool: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    ran: bool = True
    scope_ok: bool = True
    target: str | None = "https://www.trip.com"
    command: str = "nuclei -u https://www.trip.com"
    output_files: list = field(default_factory=list)


class FakeElog:
    def __init__(self):
        self.events = []
        self._current_phase = "fingerprint"

    def emit(self, type, *, host=None, phase=None, detail=None, parent=None):
        self.events.append({"type": type, "detail": detail or {}})
        return f"e{len(self.events)}"

    def subsystem(self, name, *, host=None, phase=None, **counters):
        self.events.append({"type": "subsystem", "detail": {"name": name, **counters}})


NUCLEI = {"name": "nuclei", "invoke": "nuclei -u {target}",
          "health": {"net_class": "proxied", "degrade_policy": "block",
                     "required_for": ["fingerprint"],
                     "runtime": {"expect": {"min_duration_ms": 25000}}}}
HTTPX = {"name": "httpx-fp", "invoke": "httpx -u {target} -json",
         "health": {"net_class": "proxied", "degrade_policy": "block",
                    "required_for": ["recon"],
                    "runtime": {"expect": {"format": "json"}}}}


def test_a_contract_violation_emits_tool_degraded(tmp_path):
    elog = FakeElog()
    calls = []

    def runner(tool, target, extra_args=()):
        calls.append(tool)
        return FakeResult("nuclei", 0, stdout="", duration_s=10.393)

    wrapped = _instrument_runner(runner, elog, tmp_path, registry=[NUCLEI, HTTPX])
    wrapped("nuclei", "https://www.trip.com")

    degraded = [e for e in elog.events if e["type"] == "tool_degraded"]
    assert len(degraded) == 1
    assert degraded[0]["detail"]["tool"] == "nuclei"
    assert degraded[0]["detail"]["reason"] == "impossible_speed"


def test_a_degraded_tool_is_not_run_again(tmp_path):
    elog = FakeElog()
    calls = []

    def runner(tool, target, extra_args=()):
        calls.append(target)
        return FakeResult("nuclei", 0, stdout="", duration_s=10.393)

    wrapped = _instrument_runner(runner, elog, tmp_path, registry=[NUCLEI])
    wrapped("nuclei", "https://a.trip.com")
    wrapped("nuclei", "https://b.trip.com")
    wrapped("nuclei", "https://c.trip.com")

    assert calls == ["https://a.trip.com"]          # only the first actually ran
    # The skipped calls still return a ToolResult-shaped object, never None:
    res = wrapped("nuclei", "https://d.trip.com")
    assert res.ran is False and res.exit_code == 123
    # ...and the alarm is not re-emitted for every skip.
    assert len([e for e in elog.events if e["type"] == "tool_degraded"]) == 1


def test_a_preflight_disabled_tool_never_runs_at_all(tmp_path):
    elog = FakeElog()
    calls = []

    def runner(tool, target, extra_args=()):
        calls.append(tool)
        return FakeResult("gau", 0, stdout="x" * 100, duration_s=30.0)

    wrapped = _instrument_runner(runner, elog, tmp_path, registry=[],
                                 disabled={"gau"})
    res = wrapped("gau", "https://www.trip.com")
    assert calls == []
    assert res.ran is False


def test_a_healthy_tool_is_untouched(tmp_path):
    elog = FakeElog()

    def runner(tool, target, extra_args=()):
        return FakeResult("httpx-fp", 0, stdout='{"status_code":200}', duration_s=1.2)

    wrapped = _instrument_runner(runner, elog, tmp_path, registry=[HTTPX])
    for n in range(3):
        assert wrapped("httpx-fp", f"https://{n}.trip.com").ran is True
    assert [e for e in elog.events if e["type"] == "tool_degraded"] == []
    assert len([e for e in elog.events if e["type"] == "tool_run"]) == 3


def test_tool_run_events_are_still_emitted_exactly_as_before(tmp_path):
    elog = FakeElog()

    def runner(tool, target, extra_args=()):
        return FakeResult("httpx-fp", 0, stdout='{"status_code":200}', duration_s=1.2)

    wrapped = _instrument_runner(runner, elog, tmp_path)   # no registry: back-compat
    wrapped("httpx-fp", "https://www.trip.com")
    run_events = [e for e in elog.events if e["type"] == "tool_run"]
    assert len(run_events) == 1
    d = run_events[0]["detail"]
    assert d["tool"] == "httpx-fp" and d["exit"] == 0 and d["stdout_bytes"] == 19
    assert d["result_ref"].endswith("tool_0.txt")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_runtime_degrade.py -v`
Expected: FAIL — `TypeError: _instrument_runner() got an unexpected keyword argument 'registry'`

- [ ] **Step 3: Write minimal implementation**

In `agent/orchestrator.py`, change `_instrument_runner`'s signature and add the skip/judge logic around the existing body:

```python
def _instrument_runner(runner_fn, elog, evidence_dir: Path, *,
                       registry=None, disabled=None):
    """Wrap a (tool, target, extra_args=())->ToolResult callable so every call lands on the
    timeline as a tool_run event. Every run — including ones that exit non-zero
    or produce no stdout — writes a full evidence/tool_<n>.txt (command + exit +
    both streams); the event keeps 200-char stdout/stderr summaries + a relative
    result_ref. The file is named by a lock-guarded counter (not the event id) so
    concurrent fingerprint-pool calls can't collide, and result_ref is computed
    BEFORE the emit so it is part of the persisted record.

    Also the runtime half of the health gate: a result that violates its tool's
    `runtime` contract emits one tool_degraded event and the tool is skipped for
    the rest of the run. Without this, trip-focus retried four dead tools 322
    times for nothing. `registry`/`disabled` are optional — omitted, the wrapper
    behaves exactly as before."""
    from amaterasu.arsenal.health import check_output
    evidence_dir = Path(evidence_dir)
    counter = {"n": 0}
    lock = threading.Lock()
    cards = {t["name"]: t for t in (registry or [])}
    dead = disabled if disabled is not None else set()

    def _skipped(tool, target):
        from amaterasu.arsenal.runner import ToolResult
        return ToolResult(tool, target, "", 123,
                          stderr="skipped: tool degraded earlier in this run",
                          scope_ok=True, ran=False)

    def wrapped(tool, target, extra_args=()):
        if tool in dead:
            return _skipped(tool, target)
        # extra_args must be forwarded, not swallowed: run() wraps the runner
        # before any phase sees it, so dropping it here would make every
        # extra_args-using dispatcher (nmap -oX, gowitness --write-jsonl) raise
        # TypeError inside its own fail-soft except and silently produce nothing.
        res = runner_fn(tool, target, extra_args=extra_args) if extra_args \
            else runner_fn(tool, target)
        ...
        # (existing body unchanged, through the elog.emit("tool_run", ...) call)

        card = cards.get(tool)
        if card:
            verdict = check_output(card, res, contract="runtime")
            if verdict.degraded:
                with lock:
                    first = tool not in dead
                    dead.add(tool)
                if first:
                    elog.emit("tool_degraded", host=_host_of(tgt),
                              phase=elog._current_phase,
                              detail={"tool": tool, "reason": verdict.reason,
                                      "detail": verdict.detail,
                                      "disabled_for_run": True})
        return res

    return wrapped
```

At the `_instrument_runner` call site inside `run()`, thread the registry and the preflight-disabled set through:

```python
        from amaterasu.arsenal.registry import load_registry
        runner_fn = _instrument_runner(runner_fn, elog, evidence_dir,
                                       registry=load_registry(),
                                       disabled=dead_tools)
```

`dead_tools` is the set created by Task 6. Passing the same set object means a preflight-disabled tool and a runtime-disabled tool share one source of truth.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_runtime_degrade.py -v && python3 -m pytest agent/tests -q`
Expected: PASS for the new suite, and the full agent suite stays green (the two new parameters are keyword-only with defaults, so every existing call site is unaffected)

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/orchestrator.py agent/tests/test_runtime_degrade.py
git commit -m "feat(agent): runtime degrade alarm, one strike per tool

_instrument_runner now judges each result against its tool's runtime contract,
emits one tool_degraded event, and skips that tool for the rest of the run.
Skipped calls return a ToolResult with exit 123 rather than None, so every
fail-soft caller keeps working. registry/disabled are keyword-only with
defaults -- existing call sites are unchanged.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 8: Container fixes and the canary fixture

**Files:**
- Create: `arsenal/docker/canary/index.html`, `arsenal/docker/canary/git-config`, `arsenal/docker/canary/actuator-env.json`, `arsenal/docker/canary/app.bundle.js`, `arsenal/docker/canary/app.bundle.js.map`, `arsenal/docker/canary/nginx-canary.conf`, `arsenal/docker/canary/start-canary.sh`
- Modify: `arsenal/docker/Dockerfile`
- Test: `arsenal/tests/test_canary_fixture.py`

**Interfaces:**
- Consumes: the canary commands declared in Task 5's contracts — they target `http://127.0.0.1:9901`.
- Produces: an nginx fixture on `127.0.0.1:9901` inside the arsenal container; `chromium`, `gowitness` and nuclei templates present in the image.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_canary_fixture.py`. These are offline assertions about the fixture and the Dockerfile — no docker build required, so they run in the default suite.

```python
"""The canary fixture is what makes a capability probe possible without sending
a packet at anyone's target. Each planted artifact exists to make exactly one
tool's full chain provable."""
from pathlib import Path

CANARY = Path(__file__).resolve().parents[1] / "docker" / "canary"
DOCKERFILE = Path(__file__).resolve().parents[1] / "docker" / "Dockerfile"


def test_fixture_plants_one_artifact_per_probed_capability():
    assert (CANARY / "git-config").exists()          # nuclei exposed-git template
    assert (CANARY / "actuator-env.json").exists()   # nuclei misconfiguration set
    assert (CANARY / "app.bundle.js").exists()       # katana JS endpoint harvest
    assert (CANARY / "app.bundle.js.map").exists()   # leaklens sourcemap recovery
    assert (CANARY / "index.html").exists()          # httpx title/tech, gowitness


def test_the_planted_secret_is_what_leaklens_must_find():
    assert "CANARY_SECRET" in (CANARY / "app.bundle.js.map").read_text()


def test_the_planted_endpoints_are_what_katana_must_find():
    bundle = (CANARY / "app.bundle.js").read_text()
    assert "/api/canary-api/v1/" in bundle


def test_nginx_serves_the_fixture_on_the_contract_port():
    conf = (CANARY / "nginx-canary.conf").read_text()
    assert "listen 127.0.0.1:9901" in conf
    assert "/.git/config" in conf                     # mapped to git-config
    assert "/actuator/env" in conf
    assert "autoindex on" in conf                     # ffuf directory listing
    assert "return 403" in conf                       # byp4xx 403 fixture


def test_fixture_binds_loopback_only():
    """The fixture must never be reachable from outside the container."""
    conf = (CANARY / "nginx-canary.conf").read_text()
    assert "listen 9901" not in conf                  # i.e. not 0.0.0.0:9901
    assert "0.0.0.0:9901" not in conf


def test_dockerfile_installs_the_tools_that_were_missing():
    text = DOCKERFILE.read_text()
    assert "nuclei -update-templates" in text          # the 90 zero-byte runs
    assert "gowitness" in text                         # the 90 exit-127 runs
    assert "chromium" in text                          # katana/leaklens/gowitness
    assert "canary" in text                            # fixture copied in


def test_dockerfile_forces_container_chromium_through_the_proxy():
    """The host has no VPN: a container browser that bypasses haproxy leaks the
    real IP, which is exactly the chrome-MCP incident."""
    text = DOCKERFILE.read_text()
    assert "--proxy-server=http://haproxy:8888" in text
    assert "--webrtc-ip-handling-policy=disable_non_proxied_udp" in text
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_canary_fixture.py -v`
Expected: FAIL — `AssertionError` on the first missing fixture file

- [ ] **Step 3: Write minimal implementation**

`arsenal/docker/canary/git-config` (served at `/.git/config`, matches nuclei's `exposed-git` template):

```
[core]
	repositoryformatversion = 0
	bare = false
[remote "origin"]
	url = https://example.invalid/canary/fixture.git
	fetch = +refs/heads/*:refs/remotes/origin/*
```

`arsenal/docker/canary/actuator-env.json` (served at `/actuator/env`, matches the Spring Boot misconfiguration templates — the exact class that was the real lead in the trip-focus run):

```json
{"activeProfiles":["canary"],"propertySources":[{"name":"systemEnvironment","properties":{"CANARY_FIXTURE":{"value":"true"}}}]}
```

`arsenal/docker/canary/app.bundle.js` (katana must harvest the endpoints; the sourcemap comment is what leaklens follows):

```javascript
// Canary fixture bundle. Endpoints below exist so a crawl that actually parses
// JS can be told apart from one that only fetched the HTML.
var API_BASE = "/api/canary-api/v1/";
fetch(API_BASE + "users/me");
fetch(API_BASE + "orders/1");
fetch("/api/canary-api/v1/admin/config");
//# sourceMappingURL=app.bundle.js.map
```

`arsenal/docker/canary/app.bundle.js.map` (leaklens must recover the source and find the planted secret):

```json
{"version":3,"file":"app.bundle.js","sources":["src/config.js"],"sourcesContent":["export const config = { apiKey: \"CANARY_SECRET_AKIAIOSFODNN7EXAMPLE\", base: \"/api/canary-api/v1/\" };\n"],"names":[],"mappings":""}
```

`arsenal/docker/canary/index.html` (httpx title/tech detect, gowitness screenshot):

```html
<!doctype html>
<html><head><title>amaterasu canary fixture</title>
<meta name="generator" content="nginx">
</head><body>
<h1>canary</h1>
<a href="/api/canary-api/v1/users/me">api</a>
<script src="/app.bundle.js"></script>
</body></html>
```

`arsenal/docker/canary/nginx-canary.conf`:

```nginx
# Loopback-only fixture for arsenal health probes. Never bound to 0.0.0.0: a
# capability probe must be unreachable from outside the container.
server {
    listen 127.0.0.1:9901;
    server_name localhost;
    root /opt/canary;
    index index.html;

    location = /.git/config   { default_type text/plain; alias /opt/canary/git-config; }
    location = /actuator/env   { default_type application/json; alias /opt/canary/actuator-env.json; }
    location = /app.bundle.js      { default_type application/javascript; }
    location = /app.bundle.js.map  { default_type application/json; }

    # ffuf/gobuster: a listable directory with a known hit.
    location /admin/ { autoindex on; }

    # byp4xx: a 403 to attempt a bypass against.
    location /forbidden { return 403 "forbidden\n"; }
}
```

`arsenal/docker/canary/start-canary.sh`:

```bash
#!/bin/sh
# Start the loopback canary fixture if it is not already listening. Idempotent:
# probe_tool may be called many times per run, and docker exec gets a fresh
# process each time. Never fails the caller -- a dead fixture surfaces as a
# probe_error verdict, which is the honest signal.
set -e
if ! curl -sf -o /dev/null http://127.0.0.1:9901/ 2>/dev/null; then
    nginx -c /etc/nginx/canary.conf 2>/dev/null || true
fi
exit 0
```

Append to `arsenal/docker/Dockerfile` (after the existing extras block):

```dockerfile
# --- arsenal health probes: tools that were absent, and the canary fixture ----
# The trip-focus run (targets/trip-focus/src.trip.com/events.jsonl) proved three
# capability gaps that `which` could never see:
#   nuclei    90 runs, 0 bytes, ~10s each  -> templates were never fetched
#   gowitness 90 runs, exit 127            -> absent from the Kali base image
#   katana/leaklens  <=37 bytes / "[]"     -> no Chrome or Chromium in the image
RUN nuclei -update-templates \
 && go version >/dev/null 2>&1 || true
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      chromium nginx-light \
 && rm -rf /var/lib/apt/lists/*

# gowitness: same pattern as leaklens/byp4xx above (Go binary, built elsewhere
# and copied in) -- see the gowitness-build stage added at the top of this file.
COPY --from=gowitness-build /go/bin/gowitness /usr/local/bin/gowitness

# Container Chromium must never bypass the egress proxy: the host runs no VPN,
# so a direct browser connection leaks the operator's real IP (the chrome-MCP
# incident). Wrap the binary so every caller -- katana -headless, leaklens'
# browser capture, gowitness -- inherits the proxy and WebRTC settings.
RUN printf '%s\n' '#!/bin/sh' \
    'exec /usr/bin/chromium --headless=new --no-sandbox --disable-dev-shm-usage \\' \
    '  --proxy-server=http://haproxy:8888 \\' \
    '  --webrtc-ip-handling-policy=disable_non_proxied_udp \\' \
    '  --no-first-run --no-default-browser-check "$@"' \
    > /usr/local/bin/chrome \
 && chmod +x /usr/local/bin/chrome \
 && ln -sf /usr/local/bin/chrome /usr/local/bin/chromium-browser

# Loopback canary fixture: lets a capability probe exercise each tool's whole
# chain (binary + templates + wordlists + parser) without one packet reaching
# any target.
COPY canary/ /opt/canary/
RUN mv /opt/canary/nginx-canary.conf /etc/nginx/canary.conf \
 && mv /opt/canary/start-canary.sh /usr/local/bin/start-canary \
 && chmod +x /usr/local/bin/start-canary
```

And add the build stage near the other build stages at the top of the file:

```dockerfile
# --- gowitness build stage (github.com/sensepost/gowitness) ---
FROM golang:1.25-bookworm AS gowitness-build
ENV CGO_ENABLED=0
RUN go install github.com/sensepost/gowitness@latest
```

Finally, `probe_tool` must bring the fixture up before a `local` canary. In `arsenal/runner.py`, inside `probe_tool`, before the `exec_fn` call:

```python
    if canary_net == "local":
        # Idempotent, best-effort: a dead fixture shows up as the probe's own
        # failure rather than being masked here.
        try:
            exec_fn(["start-canary"], container=container, env={}, timeout=5)
        except Exception:                    # noqa: BLE001
            pass
```

The Task 3 tests must then be updated to account for the extra exec call — change `test_local_canary_runs_in_the_main_container_with_no_proxy_env` and the other `local` cases to record *all* calls and assert on the last one, e.g.:

```python
def test_local_canary_runs_in_the_main_container_with_no_proxy_env():
    calls = []

    def fake_exec(argv, *, container=None, env=None, timeout=None):
        calls.append({"argv": argv, "container": container, "env": env,
                      "timeout": timeout})
        if argv[0] == "start-canary":
            return 0, "", ""
        return 0, "[exposed-git] http://127.0.0.1:9901/.git/config\n", ""

    res = runner.probe_tool(NUCLEI, exec_fn=fake_exec, egress="proxy")
    assert calls[0]["argv"] == ["start-canary"]
    assert calls[-1]["container"] == CONTAINER
    assert calls[-1]["env"] == {}
    assert calls[-1]["timeout"] == runner.PROBE_TIMEOUT_S
    assert res.ran is True and res.exit_code == 0
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_canary_fixture.py arsenal/tests/test_health_probe.py -v`
Expected: PASS

Then build the image and probe for real:

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && docker compose -f arsenal/docker/docker-compose.yml build`
Expected: the build succeeds. The base `bugbounty-toolkit:latest` must exist first — if the build fails with `pull access denied for bugbounty-toolkit`, build the base from `tooling/bugbounty-docker` by hand (known prerequisite). Do not background this build with `setsid nohup`; detached runs of it have died silently before — run it as a tracked foreground or background task.

Run: `cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.arsenal.runner doctor --probe`
Expected: every probed tool OK, exit 0.

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add arsenal/docker/Dockerfile arsenal/docker/canary arsenal/runner.py \
        arsenal/tests/test_canary_fixture.py arsenal/tests/test_health_probe.py
git commit -m "feat(arsenal): install the missing tools and add the canary fixture

nuclei -update-templates (the 90 zero-byte runs), gowitness (the 90 exit-127
runs), and chromium (katana/leaklens had no browser) now exist in the image.
Container chromium is wrapped so every caller inherits --proxy-server=haproxy
and WebRTC off -- the host runs no VPN, so a direct browser connection would
leak the real IP.

The loopback nginx fixture on 127.0.0.1:9901 plants one artifact per probed
capability (/.git/config, /actuator/env, a JS bundle with endpoints, a
sourcemap carrying CANARY_SECRET, a listable dir, a 403), so a capability
probe exercises each tool's whole chain without one packet reaching a target.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 9: Health in the cost report

**Files:**
- Modify: `agent/cost_report.py`
- Test: `agent/tests/test_cost_report_health.py`

**Interfaces:**
- Consumes: `tool_degraded` events (Task 7), the `arsenal_health` subsystem event (Task 6).
- Produces: `health_section(records) -> list[str]`, called from the existing report assembly.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_cost_report_health.py`:

```python
"""A run's post-mortem must say which tools were blind and how many executions
that cost. trip-focus retried four dead tools 322 times and the report was
silent about it."""
from amaterasu.agent.cost_report import health_section


def _degraded(tool, reason):
    return {"type": "tool_degraded", "phase": "fingerprint",
            "detail": {"tool": tool, "reason": reason, "detail": "x",
                       "disabled_for_run": True}}


def _run(tool, exit_code=0, stdout_bytes=0):
    return {"type": "tool_run", "phase": "fingerprint",
            "detail": {"tool": tool, "exit": exit_code,
                       "stdout_bytes": stdout_bytes, "ran": True}}


def test_reports_each_degraded_tool_with_its_reason():
    records = [_degraded("nuclei", "impossible_speed"),
               _degraded("gowitness", "binary_missing"), _run("nuclei")]
    text = "\n".join(health_section(records))
    assert "nuclei" in text and "impossible_speed" in text
    assert "gowitness" in text and "binary_missing" in text


def test_reports_the_gate_verdict_when_present():
    records = [{"type": "subsystem",
                "detail": {"name": "arsenal_health", "probed": 10, "degraded": 2,
                           "blocked": "gau", "gate_ok": False}}]
    text = "\n".join(health_section(records))
    assert "probed=10" in text and "degraded=2" in text and "gau" in text


def test_counts_executions_saved_by_disabling():
    # Two runs of a tool before it was judged, then the alarm: the report says
    # how many more were skipped.
    records = [_run("nuclei"), _run("nuclei"), _degraded("nuclei", "impossible_speed"),
               {"type": "tool_run", "phase": "fingerprint",
                "detail": {"tool": "nuclei", "exit": 123, "ran": False,
                           "stdout_bytes": 0}}]
    text = "\n".join(health_section(records))
    assert "skipped" in text.lower()


def test_a_clean_run_says_so_in_one_line():
    assert health_section([_run("httpx-fp", stdout_bytes=900)]) == \
        ["tool health: no degraded tools"]


def test_no_events_at_all_is_not_a_crash():
    assert health_section([]) == ["tool health: no degraded tools"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_cost_report_health.py -v`
Expected: FAIL — `ImportError: cannot import name 'health_section'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/cost_report.py`:

```python
def health_section(records: list[dict]) -> list[str]:
    """Which tools went blind, why, and what the disable saved.

    A run whose discovery tools produce nothing still bills full price — the
    trip-focus run spent $5.59 over 7.4h with six of eight dead. This section
    makes that visible in the post-mortem instead of only in the raw events."""
    degraded, skipped, gate = {}, 0, None
    for rec in records or []:
        rtype = rec.get("type")
        detail = rec.get("detail") or {}
        if rtype == "tool_degraded":
            degraded.setdefault(detail.get("tool"), detail)
        elif rtype == "subsystem" and detail.get("name") == "arsenal_health":
            gate = detail
        elif rtype == "tool_run" and detail.get("exit") == 123 \
                and not detail.get("ran", True):
            skipped += 1

    if not degraded and not gate:
        return ["tool health: no degraded tools"]

    lines = []
    if gate:
        lines.append(f"preflight health gate: probed={gate.get('probed')} "
                     f"degraded={gate.get('degraded')} "
                     f"blocked={gate.get('blocked') or 'none'} "
                     f"gate_ok={gate.get('gate_ok')}")
    if degraded:
        lines.append(f"tool health: {len(degraded)} tool(s) degraded mid-run")
        for tool, detail in degraded.items():
            lines.append(f"  {tool}: {detail.get('reason')} — {detail.get('detail')}")
        lines.append(f"  {skipped} execution(s) skipped after the tools were disabled")
    elif not degraded:
        lines.append("tool health: no degraded tools")
    return lines
```

Then call it from the module's existing report assembly, appending its lines to the end of the report output. Find the function that builds the final report lines (the same one that consumes the `"tool_call", "tool_run"` branch at `agent/cost_report.py:36`) and extend its return with `health_section(records)`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_cost_report_health.py agent/tests/test_cost_report.py -v`
Expected: PASS. If an existing `test_cost_report.py` test asserts the report's exact line count or its final line, update that assertion to account for the appended health section.

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/cost_report.py agent/tests/test_cost_report_health.py
git commit -m "feat(agent): report tool health in the run post-mortem

Which tools went blind, why, the preflight gate verdict, and how many
executions the disable saved. trip-focus retried four dead tools 322 times
and nothing in the report said so.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Task 10: Acceptance — the integration probe and a real recon run

**Files:**
- Create: `arsenal/tests/test_health_integration.py`
- Modify: `docs/superpowers/specs/2026-10-03-arsenal-health-gate-design.md` (record the measured result)

**Interfaces:**
- Consumes: everything above.
- Produces: a `slow`-marked integration test and the recorded acceptance measurement.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_health_integration.py`:

```python
"""Real docker, real canary fixture. Excluded from the default suite: it needs
the arsenal image built. Run it explicitly with -m slow."""
import shutil
import subprocess

import pytest

from amaterasu.arsenal.config import CONTAINER
from amaterasu.arsenal.registry import load_registry
from amaterasu.arsenal.runner import probe_all

pytestmark = pytest.mark.slow


def _container_up() -> bool:
    if not shutil.which("docker"):
        return False
    q = subprocess.run(["docker", "ps", "--filter", f"name={CONTAINER}",
                        "--format", "{{.Names}}"], capture_output=True, text=True)
    return CONTAINER in q.stdout.split()


@pytest.mark.skipif(not _container_up(), reason="arsenal container not running")
def test_every_declared_canary_passes_against_the_real_fixture():
    report = probe_all(load_registry(), egress="proxy")
    assert report.verdicts, "no tool declared a canary"
    assert report.ok, "\n".join(report.lines())
```

Register the marker in the repo's pytest config (`pytest.ini`, `pyproject.toml`, or `setup.cfg` — whichever the repo already uses; if none exists, add `pytest.ini` with just this):

```ini
[pytest]
markers =
    slow: needs the real arsenal container and network
```

- [ ] **Step 2: Run test to verify it fails (or skips honestly)**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests/test_health_integration.py -m slow -v`
Expected: PASS if the image from Task 8 is built and the container is up; SKIP with "arsenal container not running" otherwise. A FAIL here means a contract from Task 5 does not match the real fixture — fix the contract or the fixture, not the test.

- [ ] **Step 3: Confirm the default suite excludes it**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest arsenal/tests -q`
Expected: the integration test is collected but skipped/deselected; every other arsenal test passes.

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`
Expected: the full cross-package suite is green.

- [ ] **Step 4: Run the acceptance hunt and record the numbers**

Bring the egress mesh up first (the host runs no VPN; this is the only IP cover):

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && ./arsenal/docker/egress-up.sh`

Then the acceptance run from the spec's §9:

Run: `cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.agent.orchestrator trip.com --scope amaterasu/trip.com --phases recon,fingerprint,triage --egress proxy --out-dir amaterasu/targets/trip-health`
Expected: the gate prints an all-OK health report and the run proceeds.

Measure the result from the run's own events:

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
python3 - <<'PY'
import collections, json
p = "targets/trip-health/trip.com/events.jsonl"
ev = [json.loads(l) for l in open(p, errors="replace") if l.strip()]
runs = collections.defaultdict(lambda: {"n": 0, "bytes": 0, "max_ms": 0})
for e in ev:
    if e["type"] != "tool_run":
        continue
    d = e["detail"]; r = runs[d["tool"]]
    r["n"] += 1
    r["bytes"] += d.get("stdout_bytes") or 0
    r["max_ms"] = max(r["max_ms"], d.get("duration_ms") or 0)
for tool, r in sorted(runs.items()):
    print(f"{tool:12s} runs={r['n']:3d} bytes={r['bytes']:8d} max_ms={r['max_ms']}")
print("tool_degraded:", sum(1 for e in ev if e["type"] == "tool_degraded"))
PY
```

Acceptance criteria, all from that output:
- `naabu` reports more than zero ports (bytes > 0)
- `gau` bytes > 0
- `katana` bytes > 0
- `nuclei` `max_ms` > 25000
- `tool_degraded: 0`

If any criterion fails, that is a real defect in this sub-project — fix it before closing, do not relax the criterion.

- [ ] **Step 5: Record the result and commit**

Append a `## 10. Measured result` section to the spec with the table printed above, dated, naming which criteria passed. Then:

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add arsenal/tests/test_health_integration.py pytest.ini \
        docs/superpowers/specs/2026-10-03-arsenal-health-gate-design.md
git commit -m "test(arsenal): integration probe + recorded acceptance result

A slow-marked test probes every declared canary against the real fixture, and
the spec now records the measured recon/fingerprint/triage run: per-tool run
count, output bytes, and max duration, against the five acceptance criteria.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

## Plan self-review

**Spec coverage:**

| Spec section | Task |
|---|---|
| §3.1 preflight hard gate + runtime alarm | 6 (preflight), 7 (runtime) |
| §3.2 network classes (tcp-raw, third-party-passive) | 4 (routing), 5 (declarations) |
| §3.3 chromium in the container, proxied | 8 |
| §3.4 declarative contract, central enforcement | 1, 2, 5 |
| §3 accepted risk (real-IP passive sources) | 4 (implementation + comment), 5 (`net_class`) |
| §4.1 `arsenal/health.py` functions | 1, 2, 3 |
| §4.2 changed files | 3 (runner), 4 (wrapper), 5 (tools.yaml), 6 (orchestrator + gate), 7 (instrument), 8 (Dockerfile), 9 (cost_report) |
| §4.3 contract shape | 5 |
| §4.4 canary classes | 3 (routing), 8 (fixture) |
| §5 flow, preflight and runtime | 6, 7 |
| §6 per-tool fixes | 5 (nuclei severity, ffuf timeout, net_class), 8 (templates, gowitness, chromium) |
| §6 js_api_miner | **not implemented here** — §7 of the spec defines it as a defect to root-cause, and its most likely cause (the `js.sourcemaps` list stays empty because katana and leaklens are dead) is fixed by Tasks 5 and 8. Task 10's acceptance run is what confirms or refutes that. The always-on redesign is SP-B. |
| §6 ffuf second wordlist pass | **deferred to SP-B**, flagged in Task 5 — it is a dispatch change in `agent/fingerprint.py`, not a health change |
| §7 errors and degradation | 1 (gated-out results), 3 (probe_error), 6 (gate never crashes), 7 (one strike per tool) |
| §8 testing, all five suites | 1, 2, 5, 7, 10 |
| §9 acceptance | 10 |

**Placeholder scan:** no TBD/TODO; every code step carries the actual code; every test step carries the actual assertions. The two "find the existing call site" instructions (Task 7's `_instrument_runner` wiring, Task 9's report assembly) name the exact file and the exact line to anchor on rather than describing the change abstractly.

**Type consistency:** `Verdict(tool, ok, reason, detail)` with `.degraded` is used identically in Tasks 1, 2, 3, 6. `HealthReport.verdicts` is a tuple everywhere; `.blocking(required)` takes a set and returns a tuple in both Task 2's definition and Task 6's use. `probe_plan` returns a 3-tuple `(argv, canary_net, net_class)` in Task 3's definition and in Tasks 3, 5 tests. `check_output(tool, result, *, contract)` keeps the keyword-only `contract` in Tasks 1, 3, 7. `required_tools(tools, phases)` takes the registry list first in Tasks 2 and 6. `disabled_tools(gate) -> set[str]` feeds `_instrument_runner(disabled=…)` as the same mutable set in Tasks 6 and 7. `PROBE_TIMEOUT_S` is defined once in `runner.py` and asserted in Task 3.
