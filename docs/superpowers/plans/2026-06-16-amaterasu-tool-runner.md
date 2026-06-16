# amaterasu Tool Arsenal & Scope-Safe Runner (A3) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the amaterasu agent real execution power — a curated tool registry + a scope-safe runner that runs the offensive arsenal inside an extended Kali container, with tool cards indexed into C.

**Architecture:** A candidate-pool builder parses `external_arsenal.sh` (+ cbb runners + scripts) into `tool-candidates.json`; a human/AI curation pass produces a curated `tools.yaml` (each tool with `when_to_use`/`what_for`/`avoid_when`/`safety`), enforced by a registry validator. `runner.py` gates every run on a deterministic scope check (reusing cbb `ScopeChecker` via importlib) + a confirmation gate for aggressive tools, then dispatches via `docker exec` and captures a structured `ToolResult`. Tool cards mirror A2 into C.

**Tech Stack:** Python 3.10, `pyyaml`, reuses `claude-bug-bounty/tools/scope_checker.py` (loaded by path) + `amaterasu.rag` (C), Docker, `pytest`.

**Conventions:**
- `from __future__ import annotations` at the top of every module.
- Use `python3`; pytest via `python3 -m pytest`. Run from repo root.
- Branch is `amaterasu/tool-runner` (has A1/A2/C). Do NOT create a branch.
- Runner tests use injected fakes — **no Docker, no cbb file access** in unit tests.

---

### Task 1: Config + candidate-pool builder

**Files:**
- Modify: `amaterasu/arsenal/config.py` (add A3 paths/const)
- Create: `amaterasu/arsenal/candidates.py`
- Test: `amaterasu/arsenal/tests/test_candidates.py`

- [ ] **Step 1: Add A3 constants to `config.py`**

Append to `amaterasu/arsenal/config.py`:

```python
# --- A3: tool runner ---
EXTERNAL_ARSENAL = Path("claude-bug-bounty/tools/external_arsenal.sh")
SCOPE_CHECKER = Path("claude-bug-bounty/tools/scope_checker.py")
TOOL_CANDIDATES = ARSENAL_DIR / "tool-candidates.json"
TOOLS_YAML = ARSENAL_DIR / "tools.yaml"
TOOL_CARDS_DIR = ARSENAL_DIR / "tool-cards"
CONTAINER = "amaterasu-arsenal"
```

- [ ] **Step 2: Write the failing tests**

Create `amaterasu/arsenal/tests/test_candidates.py`:

```python
from amaterasu.arsenal.candidates import (
    infer_safety, parse_external_arsenal, build_candidates,
)

ARSENAL_SAMPLE = '''
ARSENAL_TOOLS=(
  "subfinder|recon|go install x|github.com/x/subfinder"
  "nuclei|scan|go install y|github.com/y/nuclei"
  "sqlmap|sqli|brew install sqlmap|github.com/z/sqlmap"
)
'''


def test_infer_safety_by_category():
    assert infer_safety("recon") == "passive"
    assert infer_safety("scan") == "active"
    assert infer_safety("sqli") == "active"
    assert infer_safety("exploit") == "exploit"


def test_parse_external_arsenal_rows():
    rows = parse_external_arsenal(ARSENAL_SAMPLE)
    names = {r["name"]: r for r in rows}
    assert set(names) == {"subfinder", "nuclei", "sqlmap"}
    assert names["subfinder"]["category"] == "recon"
    assert names["subfinder"]["safety"] == "passive"
    assert names["nuclei"]["engine"] == "kali"
    assert names["sqlmap"]["upstream"] == "github.com/z/sqlmap"


def test_build_candidates_adds_cbb_and_scripts():
    cands = build_candidates(ARSENAL_SAMPLE)
    names = {c["name"] for c in cands}
    assert "subfinder" in names                      # from arsenal
    assert "recon-engine" in names                   # cbb runner
    assert "recon-pipeline" in names                 # scripts runner
    cbb = next(c for c in cands if c["name"] == "recon-engine")
    assert cbb["engine"] == "cbb-script"
    assert cbb["upstream"] == "claude-bug-bounty/tools/recon_engine.sh"
    # every candidate has an undecided keep flag for the curation pass
    assert all(c["keep"] is None for c in cands)
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_candidates.py -v`
Expected: FAIL `ModuleNotFoundError: No module named 'amaterasu.arsenal.candidates'`

- [ ] **Step 4: Write `candidates.py`**

Create `amaterasu/arsenal/candidates.py`:

```python
"""Build the tool candidate pool from external_arsenal.sh + cbb runners + scripts."""
from __future__ import annotations

import json
import re

from amaterasu.arsenal.config import EXTERNAL_ARSENAL, TOOL_CANDIDATES

_ROW_RE = re.compile(r'"([a-z0-9_.-]+)\|([a-z0-9_-]+)\|([^|]*)\|([^"]*)"')

_PASSIVE = {"recon", "probe", "crawl", "param", "js", "osint", "filter", "scope", "oob"}
_EXPLOIT = {"exploit"}

# cbb tools that actually run against a target (scanners/orchestrators), not helpers.
_CBB_RUNNERS = [
    "recon_engine.sh", "vuln_scanner.sh", "cve_scan.sh", "takeover_scanner.sh",
    "secrets_hunter.sh", "cicd_scanner.sh", "cloud_recon.sh", "param_discovery.sh",
    "bypass_403.sh", "osint_employees.sh", "spray_orchestrator.sh", "scope_aggregator.sh",
    "h1_idor_scanner.py", "h1_oauth_tester.py", "h1_race.py", "zero_day_fuzzer.py",
    "multipart_mutator.py", "waf_encoder.py",
]
_SCRIPT_RUNNERS = [
    "recon_pipeline.py", "wide_scope_recon.sh", "subdomain_monitor.py", "cluster_hunt.sh",
]


def infer_safety(category: str) -> str:
    if category in _EXPLOIT:
        return "exploit"
    if category in _PASSIVE:
        return "passive"
    return "active"


def parse_external_arsenal(text: str) -> list[dict]:
    rows = []
    for name, category, hint, url in _ROW_RE.findall(text):
        rows.append({
            "name": name, "category": category, "engine": "kali",
            "install_hint": hint, "upstream": url,
            "safety": infer_safety(category), "keep": None, "reason": "",
        })
    return rows


def _runner_entry(filename: str, root: str, safety: str) -> dict:
    return {
        "name": filename.rsplit(".", 1)[0].replace("_", "-"),
        "category": "cbb", "engine": "cbb-script", "install_hint": "",
        "upstream": f"{root}/{filename}", "safety": safety,
        "keep": None, "reason": "",
    }


def build_candidates(arsenal_text: str) -> list[dict]:
    cands = parse_external_arsenal(arsenal_text)
    cands += [_runner_entry(f, "claude-bug-bounty/tools", "active") for f in _CBB_RUNNERS]
    cands += [_runner_entry(f, "scripts", "passive") for f in _SCRIPT_RUNNERS]
    return cands


def main() -> None:
    text = EXTERNAL_ARSENAL.read_text(encoding="utf-8", errors="replace")
    cands = build_candidates(text)
    TOOL_CANDIDATES.write_text(json.dumps(cands, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(cands)} candidates -> {TOOL_CANDIDATES}")


if __name__ == "__main__":
    main()
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_candidates.py -v`
Expected: PASS (3 passed)

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/arsenal/config.py amaterasu/arsenal/candidates.py amaterasu/arsenal/tests/test_candidates.py
git commit -m "feat(a3): tool candidate-pool builder from external_arsenal + cbb + scripts"
```

---

### Task 2: Registry loader + validator (usage-context contract)

**Files:**
- Create: `amaterasu/arsenal/registry.py`
- Test: `amaterasu/arsenal/tests/test_registry.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/arsenal/tests/test_registry.py`:

```python
from amaterasu.arsenal.registry import validate_registry, index_by_name, SAFETY

GOOD = {
    "name": "nuclei", "category": "vuln-scan", "engine": "kali",
    "invoke": "nuclei -u {target} -silent", "target_arg": "target",
    "scope_required": True, "safety": "passive", "output": "lines",
    "when_to_use": "after recon to flag known CVEs",
    "what_for": "known-vuln signature detection",
    "avoid_when": "not for novel/logic bugs",
}


def test_valid_tool_passes():
    assert validate_registry([GOOD]) == []


def test_safety_enum_enforced():
    bad = dict(GOOD, safety="dangerous")
    assert any("safety" in e for e in validate_registry([bad]))
    assert SAFETY == {"passive", "active", "exploit"}


def test_missing_usage_context_fails():
    for field in ("when_to_use", "what_for", "avoid_when"):
        bad = dict(GOOD)
        bad[field] = ""
        errs = validate_registry([bad])
        assert any(field in e for e in errs), f"{field} not enforced"


def test_target_arg_requires_placeholder():
    bad = dict(GOOD, invoke="nuclei -silent")     # target_arg set but no {target}
    assert any("{target}" in e for e in validate_registry([bad]))


def test_index_by_name():
    idx = index_by_name([GOOD])
    assert idx["nuclei"]["category"] == "vuln-scan"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_registry.py -v`
Expected: FAIL `ModuleNotFoundError: No module named 'amaterasu.arsenal.registry'`

- [ ] **Step 3: Write `registry.py`**

Create `amaterasu/arsenal/registry.py`:

```python
"""Load + validate the curated tool registry (tools.yaml)."""
from __future__ import annotations

import yaml

from amaterasu.arsenal.config import TOOLS_YAML

SAFETY = {"passive", "active", "exploit"}
_REQUIRED = ("name", "category", "engine", "invoke", "safety", "output")
_USAGE = ("when_to_use", "what_for", "avoid_when")


def load_registry(path=TOOLS_YAML) -> list[dict]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data.get("tools", [])


def index_by_name(tools: list[dict]) -> dict:
    return {t["name"]: t for t in tools}


def validate_registry(tools: list[dict]) -> list[str]:
    errors: list[str] = []
    for t in tools:
        name = t.get("name", "<no-name>")
        for key in _REQUIRED:
            if not t.get(key):
                errors.append(f"{name}: missing required field '{key}'")
        if t.get("safety") not in SAFETY:
            errors.append(f"{name}: bad safety '{t.get('safety')}'")
        for key in _USAGE:
            if not (t.get(key) or "").strip():
                errors.append(f"{name}: missing usage context '{key}'")
        if t.get("target_arg") and "{target}" not in (t.get("invoke") or ""):
            errors.append(f"{name}: target_arg set but invoke has no '{{target}}' placeholder")
    return errors
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_registry.py -v`
Expected: PASS (5 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/arsenal/registry.py amaterasu/arsenal/tests/test_registry.py
git commit -m "feat(a3): registry loader + validator enforcing usage-context contract"
```

---

### Task 3: Author the curated `tools.yaml` (judgment + user review)

**Files:**
- Create: `amaterasu/arsenal/tool-candidates.json` (generated, committed)
- Create: `amaterasu/arsenal/tools.yaml`

This task is **judgment work, not codegen** — `candidates.py` produces the pool;
`registry.py` validates the result. The curation (keep/drop + usage context) is
recorded human/AI judgment, gated by the validator and a user review.

> **Executor note:** read the candidate pool + the relevant cbb tool/skill
> descriptions to write accurate `when_to_use`/`what_for`/`avoid_when`. The goal
> is a lean, agent-usable set (~30-45), NOT the full ~100.

- [ ] **Step 1: Build the candidate pool**

Run: `python3 -m amaterasu.arsenal.candidates`
Expected: `Wrote N candidates -> amaterasu/arsenal/tool-candidates.json` (N ≈ 90+).

- [ ] **Step 2: Curate — mark keep/drop in `tool-candidates.json`**

Edit `tool-candidates.json`: set `keep: true|false` + a one-line `reason` on every
candidate. Keep a tool only if (a) it has a clear single-shot CLI the agent can
template, (b) it adds non-redundant firepower, (c) it fits the web bug-bounty
surface. Drop interactive/expert-only/heavy/niche tools with a reason, e.g.:
```json
{ "name": "mobsf", "category": "mobile", "keep": false,
  "reason": "heavy GUI/server tool, not a single-shot CLI the agent can template" }
```

- [ ] **Step 3: Write `tools.yaml` for the kept tools**

Create `amaterasu/arsenal/tools.yaml`. Top-level key `tools:` — one entry per
KEPT candidate, with a tuned `invoke` + full usage context. Use this exact shape
(one worked example; produce ~30-45):

```yaml
# amaterasu A3 — curated tool registry. A tool is listed only if the agent can
# use it correctly. Every entry carries when_to_use / what_for / avoid_when.
tools:
  - name: nuclei
    category: vuln-scan
    engine: kali
    invoke: "nuclei -u {target} -severity critical,high -silent"
    target_arg: target
    scope_required: true
    safety: passive
    output: lines
    when_to_use: "After recon, to flag known CVEs/misconfigs on a live in-scope host or URL list."
    what_for: "Template-based detection of known-vuln signatures -> context-applicable CVEs."
    avoid_when: "Not for novel/business-logic bugs; templates only catch known patterns."

  - name: msfconsole
    category: exploit
    engine: extra
    invoke: "msfconsole -q -x {resource}"
    target_arg: null
    scope_required: true
    safety: exploit
    requires_confirmation: true
    output: lines
    when_to_use: "To confirm a matched context-CVE is actually exploitable (RCE) via its msf module."
    what_for: "Demonstrable RCE proof — the highest-impact report tier."
    avoid_when: "Never on scope alone (requires confirmation); exploit modules can crash services."
```

Decision rules: `safety: passive` (read-only scan/recon) → scope-check only;
`active` (injects payloads) and `exploit` → keep `requires_confirmation: true` on
anything that can damage/crash. cbb runners use `engine: cbb-script` with
`invoke: "bash /workspace/claude-bug-bounty/tools/<file> {target}"`.

- [ ] **Step 4: Validate the registry**

Run:
```bash
python3 -c "from amaterasu.arsenal.registry import load_registry, validate_registry; e=validate_registry(load_registry()); print('errors:', e); import sys; sys.exit(1 if e else 0)"
```
Expected: `errors: []` and exit 0. Fix `tools.yaml` until clean (every kept tool
has all three usage-context fields + valid safety).

- [ ] **Step 5: User review gate**

Present the kept set + dropped reasons to the user. Apply requested keep/drop or
usage-context changes; re-validate.

- [ ] **Step 6: Commit**

```bash
git add amaterasu/arsenal/tool-candidates.json amaterasu/arsenal/tools.yaml
git commit -m "feat(a3): curated tool registry (kept set + usage context)"
```

---

### Task 4: Runner — scope/confirm gates + dispatch + CLI

**Files:**
- Create: `amaterasu/arsenal/runner.py`
- Test: `amaterasu/arsenal/tests/test_runner.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/arsenal/tests/test_runner.py`:

```python
from amaterasu.arsenal.runner import ToolResult, build_command, run_tool

REG = [
    {"name": "nuclei", "category": "vuln-scan", "engine": "kali",
     "invoke": "nuclei -u {target} -silent", "target_arg": "target",
     "scope_required": True, "safety": "passive", "output": "lines",
     "when_to_use": "x", "what_for": "y", "avoid_when": "z"},
    {"name": "msfconsole", "category": "exploit", "engine": "extra",
     "invoke": "msfconsole -q -x {resource}", "target_arg": None,
     "scope_required": True, "safety": "exploit", "requires_confirmation": True,
     "output": "lines", "when_to_use": "x", "what_for": "y", "avoid_when": "z"},
]


def test_build_command_fills_target_and_extra_args():
    tool = REG[0]
    cmd = build_command(tool, "https://x.in-scope.com", ["-rate-limit", "50"])
    assert cmd[:3] == ["nuclei", "-u", "https://x.in-scope.com"]
    assert cmd[-2:] == ["-rate-limit", "50"]


def test_out_of_scope_blocks_execution():
    calls = []
    res = run_tool("nuclei", "https://evil.com", scope_file="ignored",
                   registry=REG,
                   scope_check=lambda target, sf: False,
                   exec_fn=lambda parts: calls.append(parts) or (0, "", ""))
    assert res.scope_ok is False
    assert res.ran is False
    assert res.exit_code == 126
    assert calls == []                         # exec_fn NEVER called


def test_in_scope_passive_runs():
    res = run_tool("nuclei", "https://x.in-scope.com", scope_file="ignored",
                   registry=REG,
                   scope_check=lambda target, sf: True,
                   exec_fn=lambda parts: (0, "finding-1\n", ""))
    assert res.scope_ok is True and res.ran is True
    assert res.exit_code == 0
    assert "finding-1" in res.stdout


def test_confirmation_gate_blocks_without_confirm():
    res = run_tool("msfconsole", target=None, scope_file=None, confirm=False,
                   registry=REG,
                   scope_check=lambda target, sf: True,
                   exec_fn=lambda parts: (0, "", ""))
    assert res.ran is False
    assert res.exit_code == 125


def test_confirmation_gate_allows_with_confirm():
    res = run_tool("msfconsole", target=None, scope_file=None, confirm=True,
                   registry=REG,
                   scope_check=lambda target, sf: True,
                   exec_fn=lambda parts: (0, "session opened", ""))
    assert res.ran is True
    assert "session opened" in res.stdout


def test_unknown_tool_raises():
    import pytest
    with pytest.raises(KeyError):
        run_tool("nope", "https://x.com", registry=REG,
                 scope_check=lambda t, s: True, exec_fn=lambda p: (0, "", ""))
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_runner.py -v`
Expected: FAIL `ModuleNotFoundError: No module named 'amaterasu.arsenal.runner'`

- [ ] **Step 3: Write `runner.py`**

Create `amaterasu/arsenal/runner.py`:

```python
"""Scope-safe tool runner: gate -> docker exec -> structured ToolResult."""
from __future__ import annotations

import argparse
import importlib.util
import shlex
import subprocess
import time
from dataclasses import dataclass, field

from amaterasu.arsenal.config import CONTAINER, SCOPE_CHECKER
from amaterasu.arsenal.registry import index_by_name, load_registry


@dataclass
class ToolResult:
    tool: str
    target: str | None
    command: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    output_files: list[str] = field(default_factory=list)
    scope_ok: bool = True
    ran: bool = False


def build_command(tool: dict, target: str | None, extra_args=()) -> list[str]:
    invoke = tool["invoke"]
    if "{target}" in invoke:
        invoke = invoke.replace("{target}", target or "")
    return shlex.split(invoke) + list(extra_args or [])


# --- default (live) dependencies; unit tests inject fakes instead ---

def _load_scope_checker_cls():
    spec = importlib.util.spec_from_file_location("cbb_scope_checker", SCOPE_CHECKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.ScopeChecker


def _read_scope_domains(scope_file) -> list[str]:
    from pathlib import Path
    p = Path(scope_file)
    if p.is_dir():
        p = p / "program.txt"
    if not p.exists():
        return []
    return [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


def _default_scope_check(target: str, scope_file) -> bool:
    domains = _read_scope_domains(scope_file)
    if not domains:
        return False                       # no scope -> deny (fail closed)
    return _load_scope_checker_cls()(domains).is_in_scope(target)


def scope_check_from_patterns(patterns: list[str]):
    """Build an ad-hoc 2-arg scope_check from explicit --allow patterns."""
    checker = _load_scope_checker_cls()([p.strip() for p in patterns if p.strip()])
    return lambda target, _scope_file=None: checker.is_in_scope(target)


def _default_exec(parts: list[str]) -> tuple[int, str, str]:
    full = ["docker", "exec", CONTAINER] + parts
    p = subprocess.run(full, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def run_tool(tool_name: str, target: str | None, extra_args=(), scope_file=None,
             confirm: bool = False, *, registry=None, scope_check=None,
             exec_fn=None) -> ToolResult:
    tools = registry if registry is not None else load_registry()
    tool = index_by_name(tools)[tool_name]          # KeyError on unknown tool
    scope_check = scope_check or _default_scope_check
    exec_fn = exec_fn or _default_exec
    cmd = build_command(tool, target, extra_args)
    cmd_str = " ".join(cmd)

    if tool.get("scope_required", True) and target:
        if not scope_check(target, scope_file):
            return ToolResult(tool_name, target, cmd_str, 126,
                              stderr=f"OUT OF SCOPE: {target}", scope_ok=False, ran=False)

    if tool.get("requires_confirmation") and not confirm:
        return ToolResult(tool_name, target, cmd_str, 125,
                          stderr="requires --confirm (aggressive/exploit tool)",
                          scope_ok=True, ran=False)

    start = time.monotonic()
    exit_code, out, err = exec_fn(cmd)
    return ToolResult(tool_name, target, cmd_str, exit_code, stdout=out, stderr=err,
                      duration_s=round(time.monotonic() - start, 3),
                      scope_ok=True, ran=True)


# --- container lifecycle + CLI ---

def _container_running() -> bool:
    q = subprocess.run(["docker", "ps", "--filter", f"name={CONTAINER}",
                        "--format", "{{.Names}}"], capture_output=True, text=True)
    return CONTAINER in q.stdout.split()


def ensure_container() -> bool:
    """Bring the amaterasu-arsenal container up (via the A3 compose) if down."""
    if _container_running():
        return True
    compose = "amaterasu/arsenal/docker/docker-compose.yml"
    subprocess.run(["docker", "compose", "-f", compose, "up", "-d"],
                   capture_output=True, text=True)
    return _container_running()


def doctor() -> int:
    up = ensure_container()
    print(f"container {CONTAINER}: {'UP' if up else 'DOWN'}")
    if not up:
        print("  -> build/run amaterasu-arsenal (see amaterasu/arsenal/docker/)")
        return 1
    missing = []
    for t in load_registry():
        if t.get("engine") in ("kali", "extra"):
            r = subprocess.run(["docker", "exec", CONTAINER, "which", t["name"]],
                               capture_output=True, text=True)
            if r.returncode != 0:
                missing.append(t["name"])
    print(f"registry tools missing in container: {missing or 'none'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="amaterasu.arsenal.runner")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    sub.add_parser("doctor")
    pr = sub.add_parser("run")
    pr.add_argument("tool")
    pr.add_argument("--target", default=None)
    pr.add_argument("--scope", default=None, help="program dir / file with scope patterns")
    pr.add_argument("--allow", default=None, help="ad-hoc comma-separated scope patterns")
    pr.add_argument("--confirm", action="store_true")
    pr.add_argument("args", nargs="*")
    a = p.parse_args(argv)

    if a.command == "list":
        for t in load_registry():
            print(f"{t['name']:22} {t.get('safety',''):8} {t.get('category','')}")
        return 0
    if a.command == "doctor":
        return doctor()
    if a.command == "run":
        sc = scope_check_from_patterns(a.allow.split(",")) if a.allow else None
        if not ensure_container():
            print(f"container {CONTAINER} not available — see amaterasu/arsenal/docker/")
            return 1
        res = run_tool(a.tool, a.target, a.args, scope_file=a.scope,
                       confirm=a.confirm, scope_check=sc)
        print(f"[{res.exit_code}] ran={res.ran} scope_ok={res.scope_ok}  {res.command}")
        if res.stdout:
            print(res.stdout)
        if res.stderr:
            print(res.stderr)
        return res.exit_code
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_runner.py -v`
Expected: PASS (6 passed)

- [ ] **Step 5: Verify CLI parses without Docker**

Run: `python3 -m amaterasu.arsenal.runner --help`
Expected: usage listing `list`, `doctor`, `run` (no import/Docker errors).

- [ ] **Step 6: Commit**

```bash
git add amaterasu/arsenal/runner.py amaterasu/arsenal/tests/test_runner.py
git commit -m "feat(a3): scope-safe runner (scope+confirm gates, docker exec, CLI)"
```

---

### Task 5: Tool cards → C

**Files:**
- Create: `amaterasu/arsenal/tool_cards.py`
- Test: `amaterasu/arsenal/tests/test_tool_cards.py`
- Modify: `amaterasu/rag/config.py` (add `TOOL_CARDS`)
- Modify: `amaterasu/rag/ingest.py` (add `tool` source + frontmatter branch)
- Test: `amaterasu/rag/tests/test_ingest.py` (add a `tool` test)

- [ ] **Step 1: Write the failing tests (tool_cards)**

Create `amaterasu/arsenal/tests/test_tool_cards.py`:

```python
from amaterasu.arsenal.tool_cards import render_card, card_tier

TOOL = {
    "name": "nuclei", "category": "vuln-scan", "safety": "passive",
    "scope_required": True, "invoke": "nuclei -u {target}",
    "when_to_use": "after recon to flag known CVEs",
    "what_for": "known-vuln signature detection",
    "avoid_when": "not for novel/logic bugs",
}


def test_render_card_frontmatter_and_context():
    out = render_card(TOOL)
    assert out.startswith("---\n")
    assert "name: nuclei" in out
    assert "doc_id: tool-nuclei" in out
    assert "impact_tier: 2" in out                 # scanner -> tier 2
    assert "safety: passive" in out
    assert "**When to use:**" in out
    assert "after recon to flag known CVEs" in out
    assert "**Avoid when:**" in out


def test_card_tier_by_role():
    # spec §12: exploit -> 0, scanner -> 2, recon -> 3
    assert card_tier({"safety": "exploit", "category": "exploit"}) == 0
    assert card_tier({"safety": "passive", "category": "vuln-scan"}) == 2
    assert card_tier({"safety": "active", "category": "sqli"}) == 2
    assert card_tier({"safety": "passive", "category": "recon"}) == 3
    assert card_tier({"safety": "passive", "category": "osint"}) == 3


def test_exploit_tool_is_tier0():
    out = render_card(dict(TOOL, name="msf", category="exploit", safety="exploit"))
    assert "impact_tier: 0" in out
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_tool_cards.py -v`
Expected: FAIL `ModuleNotFoundError: No module named 'amaterasu.arsenal.tool_cards'`

- [ ] **Step 3: Write `tool_cards.py`**

Create `amaterasu/arsenal/tool_cards.py`:

```python
"""Render registry tools into C-ingestable tool cards."""
from __future__ import annotations

from amaterasu.arsenal.config import TOOL_CARDS_DIR
from amaterasu.arsenal.registry import load_registry

# Recon/discovery roles rank lower than scanners; exploit ranks highest (tier 0).
_RECON_CATS = {"recon", "probe", "crawl", "osint", "param", "filter", "scope", "js"}


def card_tier(tool: dict) -> int:
    """Impact tier for rag_search ranking (spec §12): exploit 0, scanner 2, recon 3."""
    if tool.get("safety") == "exploit":
        return 0
    if tool.get("category", "") in _RECON_CATS:
        return 3
    return 2


def render_card(tool: dict) -> str:
    name = tool["name"]
    tier = card_tier(tool)
    front = [
        "---",
        f"name: {name}",
        f"doc_id: tool-{name}",
        f"category: {tool.get('category', '')}",
        f"safety: {tool.get('safety', '')}",
        f"scope_required: {bool(tool.get('scope_required', True))}",
        f"impact_tier: {tier}",
        "tags: []",
        "---",
        "",
        f"{name} — {tool.get('category', '')} tool.",
        "",
        f"**When to use:** {tool.get('when_to_use', '')}",
        f"**What for:** {tool.get('what_for', '')}",
        f"**Avoid when:** {tool.get('avoid_when', '')}",
        f"**Invoke:** `{tool.get('invoke', '')}`",
        "",
    ]
    return "\n".join(front)


def generate(out_dir=TOOL_CARDS_DIR) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    n = 0
    for tool in load_registry():
        (out_dir / f"{tool['name']}.md").write_text(render_card(tool), encoding="utf-8")
        n += 1
    print(f"Wrote {n} tool cards -> {out_dir}")
    return n


def main() -> None:
    generate()


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_tool_cards.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Add the `tool` source to C**

In `amaterasu/rag/config.py`, after the `ARSENAL_SKILLS = ...` line add:
```python
TOOL_CARDS = Path("amaterasu/arsenal/tool-cards")
```

In `amaterasu/rag/ingest.py`, change the config import to include `TOOL_CARDS`:
```python
from amaterasu.rag.config import ARSENAL_SKILLS, BBD_POSTS, TOOL_CARDS, WS_POSTS
```

Add a `tool` branch at the top of `meta_from_frontmatter` (right after the
existing `arsenal` branch):
```python
    if source == "tool":
        return {
            "source": "tool",
            "doc_id": fm.get("doc_id") or f"tool-{fm.get('name', '')}",
            "title": fm.get("name", ""),
            "url": "",
            "severity": None,
            "cvss": None,
            "year": None,
            "impact_vector": None,
        }
```

Add the tool-cards source to `_iter_corpus` (append to the tuple):
```python
        (TOOL_CARDS, "tool", "*.md"),
```

- [ ] **Step 6: Write the failing C test, then confirm it passes**

Append to `amaterasu/rag/tests/test_ingest.py`:
```python
TOOL_DOC = '''---
name: nuclei
doc_id: tool-nuclei
category: vuln-scan
safety: passive
scope_required: true
impact_tier: 2
tags: []
---

nuclei — vuln-scan tool.

**When to use:** after recon to flag known CVEs.'''


def test_meta_from_tool_frontmatter():
    fm, _ = parse_md(TOOL_DOC)
    m = meta_from_frontmatter(fm, "tool")
    assert m["source"] == "tool"
    assert m["doc_id"] == "tool-nuclei"
    assert m["title"] == "nuclei"


def test_tool_build_chunks_honors_impact_tier():
    fm, body = parse_md(TOOL_DOC)
    chunks = build_chunks(fm, body, "tool")
    assert chunks and all(c.impact_tier == 2 for c in chunks)
    assert chunks[0].source == "tool"
```

Run: `python3 -m pytest amaterasu/rag/tests/test_ingest.py -v`
Expected: PASS (existing + 2 new tool tests).

- [ ] **Step 7: Full suites (no regressions)**

Run: `python3 -m pytest amaterasu/rag/tests/ amaterasu/arsenal/tests/ -q`
Expected: PASS (all green).

- [ ] **Step 8: Commit**

```bash
git add amaterasu/arsenal/tool_cards.py amaterasu/arsenal/tests/test_tool_cards.py \
        amaterasu/rag/config.py amaterasu/rag/ingest.py amaterasu/rag/tests/test_ingest.py
git commit -m "feat(a3): tool cards rendered + indexed into C as 'tool' source"
```

---

### Task 6: Docker overlay + live smoke + README

**Files:**
- Create: `amaterasu/arsenal/docker/Dockerfile`
- Create: `amaterasu/arsenal/docker/docker-compose.yml`
- Create: `amaterasu/arsenal/RUNNER.md`
- Test: full suites + opt-in live smoke

- [ ] **Step 1: Run all arsenal + rag tests**

Run: `python3 -m pytest amaterasu/arsenal/tests/ amaterasu/rag/tests/ -q`
Expected: PASS (all green).

- [ ] **Step 2: Write the overlay Dockerfile**

Create `amaterasu/arsenal/docker/Dockerfile`:

```dockerfile
# amaterasu A3 — extends the base bugbounty-toolkit Kali image with the
# non-Kali extras + Metasploit (default ON). Build the base first from
# tooling/bugbounty-docker (image: bugbounty-toolkit:latest).
FROM bugbounty-toolkit:latest

# non-Kali extras
RUN git clone --depth 1 https://github.com/s0md3v/XSStrike /opt/XSStrike \
 && pip3 install --break-system-packages -r /opt/XSStrike/requirements.txt || true

# Metasploit (default ON; --build-arg WITH_METASPLOIT=false for a lean image)
ARG WITH_METASPLOIT=true
RUN if [ "$WITH_METASPLOIT" = "true" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends metasploit-framework \
      && rm -rf /var/lib/apt/lists/*; \
    fi
```

- [ ] **Step 2b: Write the compose helper `amaterasu/arsenal/docker/docker-compose.yml`**

This is what `runner.ensure_container()` brings up — it mounts the workspace (so
the cbb-script tools at `/workspace/claude-bug-bounty/tools/...` resolve), uses
host network + raw-socket caps (masscan/naabu), and keeps the container alive.

```yaml
services:
  amaterasu-arsenal:
    build:
      context: .
      dockerfile: Dockerfile
      args:
        WITH_METASPLOIT: "true"
    image: amaterasu-arsenal:latest
    container_name: amaterasu-arsenal
    hostname: amaterasu-arsenal
    stdin_open: true
    tty: true
    network_mode: host
    cap_add:
      - NET_RAW       # masscan / naabu SYN scan
      - NET_ADMIN     # interface manipulation
    volumes:
      - ${BUG_BOUNTY_DIR:-/home/lucas/projects/bug-bounty}:/workspace
    command: sleep infinity
```

- [ ] **Step 3: Generate candidates + tool cards, ingest, verify retrieval (live)**

Run:
```bash
python3 -m amaterasu.arsenal.candidates
python3 -m amaterasu.arsenal.tool_cards
python3 -m amaterasu.rag.build ingest
python3 -m amaterasu.rag.build query "scan a host for known CVEs" --source tool --k 3
```
Expected: candidates + cards written; ingest picks up the tool cards; the query
returns tool cards (e.g. `nuclei`/`cve-scan`) filtered to `source=tool`. Capture
the actual query output. (If `tools.yaml` from Task 3 has few entries, the card
count matches the kept set.)

- [ ] **Step 4: Opt-in container smoke (needs Docker + base image)**

Run (only if Docker + `bugbounty-toolkit:latest` are available; otherwise note SKIPPED):
```bash
# build the base first if needed: docker build -t bugbounty-toolkit:latest tooling/bugbounty-docker/
docker compose -f amaterasu/arsenal/docker/docker-compose.yml up -d   # builds + runs the overlay
python3 -m amaterasu.arsenal.runner doctor                            # (also calls ensure_container)
python3 -m amaterasu.arsenal.runner run subfinder --target example.com --allow "example.com,*.example.com"
python3 -m amaterasu.arsenal.runner run subfinder --target evil.com   --allow "example.com,*.example.com"
```
Expected: `doctor` reports container UP + any missing tools; the in-scope
subfinder run executes (the `/workspace` mount makes the cbb scripts resolvable);
the out-of-scope `evil.com` run returns exit 126 (`scope_ok=False`) **without
executing**. If Docker is unavailable, report DONE_WITH_CONCERNS noting the smoke
was skipped (unit tests already cover the gate logic with fakes).

- [ ] **Step 5: Write `amaterasu/arsenal/RUNNER.md`**

Create `amaterasu/arsenal/RUNNER.md`:

```markdown
# amaterasu Arsenal — Tool Runner (A3)

Runs the curated offensive arsenal inside an extended Kali container, behind a
deterministic scope gate.

## Build + run the image

    # 1) base (once), from tooling/bugbounty-docker:
    docker build -t bugbounty-toolkit:latest tooling/bugbounty-docker/
    # 2) amaterasu overlay (XSStrike + Metasploit) + run with /workspace mount + caps:
    docker compose -f amaterasu/arsenal/docker/docker-compose.yml up -d

`runner doctor` / `runner run` call `ensure_container()` which brings this up
automatically if it's down.

## Registry

`tools.yaml` is the curated catalog (~30-45 tools). Each entry has when_to_use /
what_for / avoid_when / safety. Rebuild the candidate pool with
`python3 -m amaterasu.arsenal.candidates` (writes tool-candidates.json with
keep/drop rationale); the curated tools.yaml is hand-authored from it.

## Run

    python3 -m amaterasu.arsenal.runner list                 # catalog
    python3 -m amaterasu.arsenal.runner doctor               # container + tool health
    python3 -m amaterasu.arsenal.runner run nuclei --target https://x.in-scope.com --scope <program-dir>
    python3 -m amaterasu.arsenal.runner run sqlmap --target <url> --scope <dir> --confirm

Every run is scope-checked first (reuses cbb `scope_checker.py`, fail-closed: no
scope file = denied). `safety: active|exploit` tools also require `--confirm`.
Nothing executes against a target without `scope_ok`.

## Tool cards in C

    python3 -m amaterasu.arsenal.tool_cards     # render cards
    python3 -m amaterasu.rag.build ingest       # index as source="tool"
    python3 -m amaterasu.rag.build query "confirm SSRF" --source tool

`rag_search` co-returns the technique writeup + the tool to run it (when/why/whether).

Out of scope (A4): browser-use, Burp/Caido/HackerOne MCP clients, bughunter/engine.
```

- [ ] **Step 6: Commit**

```bash
git add amaterasu/arsenal/docker/Dockerfile amaterasu/arsenal/docker/docker-compose.yml \
        amaterasu/arsenal/RUNNER.md amaterasu/arsenal/tool-cards
git commit -m "feat(a3): kali overlay image + compose + tool cards + RUNNER.md"
```

---

## Final note for the executor

After all tasks: dispatch a final whole-implementation review (focus: the scope
gate fails closed and is never bypassed, the confirmation gate blocks
exploit/active tools, `build_command` templating is injection-safe for the
validated target, the curation has real usage context, and the C `tool` source
ingests). Then use superpowers:finishing-a-development-branch. `tools.yaml`,
`tool-candidates.json`, and `tool-cards/` are committed; the Docker images and
`chroma/` are not.
