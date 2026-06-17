# amaterasu Agent MCP Hands (A4b) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the A4a hunt/validate agents real MCP hands (rag_search + HackerOne + Burp + Caido) with a preflight Burp decision gate that never silently degrades a run, plus `--phases`/`--provider`/`--burp` CLI polish.

**Architecture:** Extend `ClaudeCodeProvider` to pass `--mcp-config`/`--strict-mcp-config`/`--allowedTools`; add a `preflight.py` that probes Burp reachability and gates the run (warn+ask interactively, abort headless); thread the preflight result and a `phases` filter through the orchestrator. `--mock` stays fully offline (no MCP, no preflight).

**Tech Stack:** Python 3.10, stdlib `socket`/`subprocess`, reuses A4a `amaterasu/agent/`, `pytest`.

**Conventions:**
- `from __future__ import annotations` atop new modules.
- `python3`; pytest via `python3 -m pytest`. Run from repo root.
- Branch `amaterasu/agent-mcp` (has A4a + all prior). Do NOT branch.
- Unit tests mock `subprocess`/inject `probe`/`input_fn` — NO real `claude`, NO real Burp, NO network.

---

### Task 1: Provider MCP support + the MCP bundle

**Files:**
- Modify: `amaterasu/agent/provider.py`
- Create: `amaterasu/agent/mcp/amaterasu-mcp.json`
- Test: `amaterasu/agent/tests/test_provider_mcp.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/agent/tests/test_provider_mcp.py`:
```python
import json
from pathlib import Path

from amaterasu.agent import provider as prov
from amaterasu.agent.provider import ClaudeCodeProvider, DEFAULT_ALLOWED


class _CP:
    def __init__(self, out):
        self.returncode, self.stdout, self.stderr = 0, out, ""


def _patch_run(monkeypatch, captured):
    def fake_run(cmd, capture_output, text, timeout):
        captured["cmd"] = cmd
        return _CP(json.dumps({"result": "OUT"}))
    monkeypatch.setattr(prov.subprocess, "run", fake_run)


def test_provider_without_mcp_matches_a4a(monkeypatch):
    captured = {}
    _patch_run(monkeypatch, captured)
    ClaudeCodeProvider().complete("p", model="m", max_turns=1, timeout=1, tools_on=False)
    assert "--mcp-config" not in captured["cmd"]
    assert "--allowedTools" not in captured["cmd"]


def test_provider_with_mcp_adds_flags(monkeypatch, tmp_path):
    captured = {}
    _patch_run(monkeypatch, captured)
    cfg = tmp_path / "b.json"
    cfg.write_text("{}")
    ClaudeCodeProvider(mcp_config=cfg).complete("p", model="m", max_turns=1, timeout=1, tools_on=False)
    cmd = captured["cmd"]
    assert "--mcp-config" in cmd and str(cfg) in cmd
    assert "--strict-mcp-config" in cmd
    assert "--allowedTools" in cmd
    joined = cmd[cmd.index("--allowedTools") + 1]
    assert "mcp__burp__*" in joined and "mcp__rag__rag_search" in joined


def test_provider_custom_allowed_tools_drop_burp(monkeypatch, tmp_path):
    captured = {}
    _patch_run(monkeypatch, captured)
    cfg = tmp_path / "b.json"
    cfg.write_text("{}")
    no_burp = [t for t in DEFAULT_ALLOWED if not t.startswith("mcp__burp")]
    ClaudeCodeProvider(mcp_config=cfg, allowed_tools=no_burp).complete(
        "p", model="m", max_turns=1, timeout=1, tools_on=False)
    joined = captured["cmd"][captured["cmd"].index("--allowedTools") + 1]
    assert "mcp__burp__*" not in joined
    assert "mcp__rag__rag_search" in joined


def test_bundle_json_declares_four_servers():
    data = json.loads(Path("amaterasu/agent/mcp/amaterasu-mcp.json").read_text())
    assert set(data["mcpServers"]) == {"rag", "hackerone", "burp", "caido"}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_provider_mcp.py -v`
Expected: FAIL (`ImportError: cannot import name 'DEFAULT_ALLOWED'` and missing bundle).

- [ ] **Step 3: Create the MCP bundle**

Create `amaterasu/agent/mcp/amaterasu-mcp.json`:
```json
{
  "mcpServers": {
    "rag": {
      "command": "python3",
      "args": ["-m", "amaterasu.rag.mcp_server"]
    },
    "hackerone": {
      "command": "python3",
      "args": ["claude-bug-bounty/mcp/hackerone-mcp/server.py"]
    },
    "burp": {
      "command": "java",
      "args": ["-jar", "${BURP_MCP_JAR}", "--sse-url", "${BURP_MCP_URL:-http://localhost:9876}"]
    },
    "caido": {
      "command": "python3",
      "args": ["claude-bug-bounty/mcp/caido-mcp-client/server.py"]
    }
  }
}
```

- [ ] **Step 4: Modify `provider.py`**

In `amaterasu/agent/provider.py`, add the constant after the imports (before `class LLMProvider`):
```python
# Hands granted to tool-using agents (hunt/validate). Burp is the preferred
# request path (auditable); rag_search is ad-hoc retrieval; hackerone is intel.
DEFAULT_ALLOWED = ["Bash(curl:*)", "Bash(python3:*)", "Bash(jq:*)",
                   "mcp__rag__rag_search", "mcp__hackerone__*", "mcp__burp__*"]
```

Replace the whole `ClaudeCodeProvider` class with:
```python
class ClaudeCodeProvider:
    """Default provider — headless `claude -p`. Returns the agent's result text.

    With an `mcp_config`, the dispatched agent gets MCP hands (Burp proxy,
    rag_search, HackerOne) via `--mcp-config` + `--allowedTools`.
    """

    def __init__(self, mcp_config=None, allowed_tools: list[str] | None = None):
        self.mcp_config = mcp_config
        self.allowed_tools = allowed_tools if allowed_tools is not None else DEFAULT_ALLOWED

    def complete(self, prompt: str, *, model: str = "claude-sonnet-4-6",
                 max_turns: int = 40, timeout: int = 600, tools_on: bool = False) -> str:
        cmd = ["claude", "-p", prompt,
               "--permission-mode", "bypassPermissions",
               "--max-turns", str(max_turns), "--model", model,
               "--output-format", "json"]
        if self.mcp_config:
            cmd += ["--mcp-config", str(self.mcp_config), "--strict-mcp-config",
                    "--allowedTools", ",".join(self.allowed_tools)]
        if not tools_on:
            cmd.append("--disable-slash-commands")
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return ""
        try:
            return json.loads(p.stdout).get("result") or ""
        except Exception:
            return p.stdout[:500]
```

(`FakeProvider` is unchanged — it already ignores the kwargs.)

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_provider_mcp.py amaterasu/agent/tests/test_provider.py -v`
Expected: PASS (the A4a `test_provider.py` still passes — default behavior unchanged).

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/agent/provider.py amaterasu/agent/mcp/amaterasu-mcp.json \
        amaterasu/agent/tests/test_provider_mcp.py
git commit -m "feat(agent): provider MCP wiring + amaterasu MCP bundle"
```

---

### Task 2: Preflight + Burp decision gate

**Files:**
- Create: `amaterasu/agent/preflight.py`
- Test: `amaterasu/agent/tests/test_preflight.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/agent/tests/test_preflight.py`:
```python
import pytest

from amaterasu.agent.preflight import preflight, PreflightAbort


def test_off_skips_probe_and_runs_without_burp():
    calls = []
    out = preflight(burp_mode="off", burp_url="http://x:9876", interactive=True,
                    probe=lambda u, timeout=1.0: calls.append(u) or True)
    assert out == {"burp": "off"}
    assert calls == []                       # probe never called when off


def test_auto_up_uses_burp():
    out = preflight(burp_mode="auto", burp_url="http://x:9876", interactive=False,
                    probe=lambda u, timeout=1.0: True)
    assert out == {"burp": "on"}


def test_require_down_aborts():
    with pytest.raises(PreflightAbort):
        preflight(burp_mode="require", burp_url="http://x:9876", interactive=True,
                  probe=lambda u, timeout=1.0: False)


def test_auto_down_headless_aborts_no_silent_run():
    with pytest.raises(PreflightAbort):
        preflight(burp_mode="auto", burp_url="http://x:9876", interactive=False,
                  probe=lambda u, timeout=1.0: False, log_fn=lambda *a: None)


def test_auto_down_interactive_yes_runs_without_burp():
    out = preflight(burp_mode="auto", burp_url="http://x:9876", interactive=True,
                    probe=lambda u, timeout=1.0: False,
                    input_fn=lambda _prompt: "y", log_fn=lambda *a: None)
    assert out == {"burp": "off"}


def test_auto_down_interactive_no_aborts():
    with pytest.raises(PreflightAbort):
        preflight(burp_mode="auto", burp_url="http://x:9876", interactive=True,
                  probe=lambda u, timeout=1.0: False,
                  input_fn=lambda _prompt: "", log_fn=lambda *a: None)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_preflight.py -v`
Expected: FAIL `ModuleNotFoundError`

- [ ] **Step 3: Write `preflight.py`**

Create `amaterasu/agent/preflight.py`:
```python
"""Preflight reachability check + Burp decision gate (never silently degrade)."""
from __future__ import annotations

import socket
from urllib.parse import urlparse

_SETUP_HINT = ("Setup: in Burp, install the 'MCP Server' extension (BApp Store) "
               "and enable it; set BURP_MCP_URL / BURP_MCP_JAR. See "
               "amaterasu/agent/AGENT.md.")


class PreflightAbort(Exception):
    """Raised when the run must not proceed (Burp required/declined)."""


def probe_burp(url: str, timeout: float = 1.0) -> bool:
    """Cheap TCP reachability check on the Burp MCP endpoint."""
    u = urlparse(url if "://" in url else "http://" + url)
    host, port = u.hostname or "localhost", u.port or 80
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def preflight(*, burp_mode: str, burp_url: str, interactive: bool,
              probe=probe_burp, input_fn=input, log_fn=print) -> dict:
    """Decide whether to run with Burp. Returns {"burp": "on"|"off"} or aborts."""
    if burp_mode == "off":
        return {"burp": "off"}

    if probe(burp_url):
        return {"burp": "on"}

    # Burp not reachable.
    if burp_mode == "require":
        raise PreflightAbort(f"Burp MCP required but not reachable at {burp_url}. {_SETUP_HINT}")

    # auto + down: warn, never silently continue.
    log_fn(f"WARNING: Burp MCP not reachable at {burp_url}. {_SETUP_HINT}")
    if interactive:
        ans = (input_fn("Continue without Burp? [y/N] ") or "").strip().lower()
        if ans == "y":
            return {"burp": "off"}
        raise PreflightAbort("Aborted: Burp not available and user declined to continue.")
    raise PreflightAbort(
        "Burp MCP not reachable — pass --burp off to run without it, "
        "or --burp require to enforce it.")
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_preflight.py -v`
Expected: PASS (6 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/preflight.py amaterasu/agent/tests/test_preflight.py
git commit -m "feat(agent): preflight Burp reachability + decision gate"
```

---

### Task 3: Orchestrator `--phases` / `--provider` / `--burp` + preflight wiring

**Files:**
- Modify: `amaterasu/agent/orchestrator.py`
- Test: `amaterasu/agent/tests/test_orchestrator_phases.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/agent/tests/test_orchestrator_phases.py`:
```python
from amaterasu.agent.orchestrator import run, _make_provider
from amaterasu.agent.provider import FakeProvider, ClaudeCodeProvider


class _Res:
    def __init__(self, out): self.stdout = out


def test_phases_subset_skips_llm_phases(tmp_path):
    # recon,rank,analyst only -> no hunt/validate/report agent calls
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([])
    seed = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, phases=["recon", "rank", "analyst"])
    assert provider.calls == []                       # no hunt/validate/report dispatched
    assert "api.t.com" in [s["host"] for s in apex.state["subdomains"]]
    assert not (tmp_path / "t.com" / "report.md").exists()   # report phase skipped


def test_make_provider_claude_code(tmp_path):
    p = _make_provider("claude-code", mcp_config=tmp_path / "b.json",
                       allowed_tools=["mcp__rag__rag_search"])
    assert isinstance(p, ClaudeCodeProvider)
    assert p.allowed_tools == ["mcp__rag__rag_search"]


def test_make_provider_unknown_raises():
    import pytest
    with pytest.raises(ValueError):
        _make_provider("deepseek", mcp_config=None, allowed_tools=None)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py -v`
Expected: FAIL (`run()` has no `phases` kwarg; `_make_provider` missing).

- [ ] **Step 3: Modify `orchestrator.py`**

(a) Update the imports at the top — add `import os` and `import sys` (they are needed by `main`), and import `PHASES`:
Change:
```python
from amaterasu.agent.config import DEFAULT_MODEL, MAX_HUNTS, TARGETS_DIR
```
to:
```python
import os
import sys

from amaterasu.agent.config import DEFAULT_MODEL, MAX_HUNTS, PHASES, TARGETS_DIR
```

(b) Add a `phases` parameter to `run` and guard the LLM phases. Change the `run`
signature line:
```python
def run(apex_host: str, *, in_scope: list[str], out_scope: list[str] | None = None,
        base: Path = TARGETS_DIR, provider, runner_fn, query_fn,
        seed_surface: list[dict] | None = None, model: str = DEFAULT_MODEL,
        max_hunts: int = MAX_HUNTS) -> Apex:
```
to:
```python
def run(apex_host: str, *, in_scope: list[str], out_scope: list[str] | None = None,
        base: Path = TARGETS_DIR, provider, runner_fn, query_fn,
        seed_surface: list[dict] | None = None, model: str = DEFAULT_MODEL,
        max_hunts: int = MAX_HUNTS, phases: list[str] | None = None) -> Apex:
    phases = phases or PHASES
```

Wrap the recon discovery in a phase guard. Change:
```python
    # recon: discover in-scope subdomains
    for host in recon_mod.discover(apex_host, gate, runner_fn=runner_fn):
        apex.add_subdomain(host, live=True, tech=[])
```
to:
```python
    # recon: discover in-scope subdomains
    if "recon" in phases:
        for host in recon_mod.discover(apex_host, gate, runner_fn=runner_fn):
            apex.add_subdomain(host, live=True, tech=[])
```

Guard analyst / hunt / validate inside the surface loop. Change:
```python
            # analyst (deterministic RAG)
            apex.set_phase("analyst")
            for intel in analyst_mod.analyze(
                    f"{item.get('vuln_class','')} {' '.join(sub.get('tech', []))}".strip(),
                    query_fn=query_fn):
                apex.add_intel(intel)
            # hunt (LLM)
            apex.set_phase("hunt")
            hunts += 1
            sd.mark_tested(key)
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider, model=model)
            for cand in (hres["data"] or []):
                sd.add_candidate(cand)
                # validate (LLM) + scope audit (code)
                apex.set_phase("validate")
                vres = run_agent("validate", _validate_body(cand), in_scope,
                                 provider=provider, model=model)
                vdata = vres["data"] or {}
                touched_out = scope_audit(cand.get("poc", "") + " " + str(vdata.get("poc", "")), gate)
                if vdata.get("confirmed") and not touched_out:
                    sd.confirm({"vuln_class": cand.get("vuln_class"),
                                "severity": vdata.get("severity", "unknown"),
                                "poc": vdata.get("poc") or cand.get("poc"),
                                "evidence": ""})
```
to:
```python
            # analyst (deterministic RAG)
            if "analyst" in phases:
                apex.set_phase("analyst")
                for intel in analyst_mod.analyze(
                        f"{item.get('vuln_class','')} {' '.join(sub.get('tech', []))}".strip(),
                        query_fn=query_fn):
                    apex.add_intel(intel)
            # hunt (LLM)
            if "hunt" not in phases:
                continue
            apex.set_phase("hunt")
            hunts += 1
            sd.mark_tested(key)
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider, model=model)
            for cand in (hres["data"] or []):
                sd.add_candidate(cand)
                if "validate" not in phases:
                    continue
                # validate (LLM) + scope audit (code)
                apex.set_phase("validate")
                vres = run_agent("validate", _validate_body(cand), in_scope,
                                 provider=provider, model=model)
                vdata = vres["data"] or {}
                touched_out = scope_audit(cand.get("poc", "") + " " + str(vdata.get("poc", "")), gate)
                if vdata.get("confirmed") and not touched_out:
                    sd.confirm({"vuln_class": cand.get("vuln_class"),
                                "severity": vdata.get("severity", "unknown"),
                                "poc": vdata.get("poc") or cand.get("poc"),
                                "evidence": ""})
```

Guard the report phase. Change:
```python
    apex.rollup()
    apex.set_phase("report")
    rres = run_agent("report", f"Write a report for: {apex.state['confirmed']}", in_scope,
                     provider=provider, model=model)
    (apex.dir / "report.md").write_text(
        (rres["raw"] or "# amaterasu report\n\nNo confirmed findings.\n"), encoding="utf-8")
    apex.save()
    return apex
```
to:
```python
    apex.rollup()
    if "report" in phases:
        apex.set_phase("report")
        rres = run_agent("report", f"Write a report for: {apex.state['confirmed']}", in_scope,
                         provider=provider, model=model)
        (apex.dir / "report.md").write_text(
            (rres["raw"] or "# amaterasu report\n\nNo confirmed findings.\n"), encoding="utf-8")
    apex.save()
    return apex
```

(c) Add the provider registry helper just above `main`:
```python
def _make_provider(name: str, *, mcp_config, allowed_tools):
    if name == "claude-code":
        from amaterasu.agent.provider import ClaudeCodeProvider
        return ClaudeCodeProvider(mcp_config=mcp_config, allowed_tools=allowed_tools)
    raise ValueError(f"unknown provider '{name}' (A4b ships only 'claude-code')")
```

(d) Replace `main` with the MCP/preflight-wired version:
```python
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="amaterasu.agent.orchestrator",
                                description="amaterasu impact-first hunt orchestrator.")
    p.add_argument("apex")
    p.add_argument("--scope", required=True, help="program dir / file with in-scope patterns")
    p.add_argument("--max-hunts", type=int, default=MAX_HUNTS)
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--provider", default="claude-code")
    p.add_argument("--phases", default=None, help="comma list, e.g. recon,rank,analyst")
    p.add_argument("--burp", default="auto", choices=["auto", "require", "off"])
    p.add_argument("--mock", action="store_true")
    args = p.parse_args(argv)

    in_scope = _read_scope(args.scope)
    phases = args.phases.split(",") if args.phases else None

    if args.mock:
        from amaterasu.agent.provider import FakeProvider
        provider, runner_fn, query_fn = FakeProvider([]), (lambda t, x: _Empty()), (lambda t: [])
    else:
        from amaterasu.agent.preflight import PreflightAbort, preflight
        from amaterasu.agent.provider import DEFAULT_ALLOWED
        from amaterasu.arsenal.runner import run_tool
        from amaterasu.rag.embed import Embedder
        from amaterasu.rag.query import query as rag_query
        from amaterasu.rag.store import Store

        bundle = Path(__file__).parent / "mcp" / "amaterasu-mcp.json"
        burp_url = os.environ.get("BURP_MCP_URL", "http://localhost:9876")
        try:
            pf = preflight(burp_mode=args.burp, burp_url=burp_url,
                           interactive=sys.stdin.isatty())
        except PreflightAbort as exc:
            print(exc)
            return 2
        allowed = [t for t in DEFAULT_ALLOWED
                   if pf["burp"] == "on" or not t.startswith("mcp__burp")]
        provider = _make_provider(args.provider, mcp_config=bundle, allowed_tools=allowed)
        emb, store = Embedder(), Store()
        runner_fn = lambda tool, target: run_tool(tool, target, scope_file=args.scope)
        query_fn = lambda text: rag_query(text, embedder=emb, store=store)

    apex = run(args.apex, in_scope=in_scope, base=TARGETS_DIR, provider=provider,
               runner_fn=runner_fn, query_fn=query_fn, max_hunts=args.max_hunts,
               model=args.model, phases=phases)
    print(f"phase={apex.state['phase']} confirmed={len(apex.state['confirmed'])} "
          f"-> {apex.dir}")
    return 0
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py amaterasu/agent/tests/test_orchestrator.py -v`
Expected: PASS (new phase tests + the A4a end-to-end mock test still green).

- [ ] **Step 5: Verify CLI parses with the new flags**

Run: `python3 -m amaterasu.agent.orchestrator --help`
Expected: usage lists `--provider`, `--phases`, `--burp {auto,require,off}`, `--mock`.

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py
git commit -m "feat(agent): --phases/--provider/--burp + preflight-wired MCP provider"
```

---

### Task 4: Docs (Burp setup) + full suite

**Files:**
- Modify: `amaterasu/agent/AGENT.md`
- Test: full agent suite

- [ ] **Step 1: Run the full agent suite**

Run: `python3 -m pytest amaterasu/agent/tests/ -q`
Expected: PASS (A4a's 21 + A4b's new tests, all green, all offline).

- [ ] **Step 2: Add the MCP + Burp section to `AGENT.md`**

Append to `amaterasu/agent/AGENT.md`:
```markdown

## MCP hands (A4b)

hunt/validate agents get MCP tools via `amaterasu/agent/mcp/amaterasu-mcp.json`:

- `rag` — ad-hoc `rag_search` mid-hunt (always available; local python).
- `hackerone` — program policy + disclosed-report intel (always; public API).
- `burp` — proxy hands: send/replay requests through Burp (auditable). Optional.
- `caido` — alternative proxy. Optional.

### Burp MCP setup (one-time)

Burp MCP is not "just open Burp":

1. Run Burp Suite.
2. Install the **"MCP Server"** extension from the BApp Store and enable it
   (it listens on an SSE endpoint, default `http://localhost:9876`).
3. Export `BURP_MCP_URL` (and `BURP_MCP_JAR` if your setup uses the proxy jar).

### Burp gate

A missing Burp never silently degrades a run:

    --burp auto      # default: if Burp is down, warn + ask (interactive) or
                     #          abort (headless). Never runs silently without it.
    --burp require   # abort if Burp is not reachable
    --burp off       # run without Burp on purpose (agent uses Bash curl)

### CLI

    python3 -m amaterasu.agent.orchestrator <apex> --scope <dir> \
        [--phases recon,rank,analyst] [--provider claude-code] [--burp auto] [--mock]

`--phases` runs a subset (e.g. map the surface without spending LLM tokens on
hunt/validate); it composes with automatic resume over `targets/<apex>/`.
```

- [ ] **Step 3: Commit**

```bash
git add amaterasu/agent/AGENT.md
git commit -m "docs(agent): MCP hands + Burp setup + --burp/--phases usage"
```

---

## Final note for the executor

After all tasks: dispatch a final whole-implementation review (focus: the
provider builds correct MCP argv, the preflight gate genuinely cannot silently
run without Burp in any mode/branch, `--phases` skips the right phases, and
`--mock` + all A4a tests stay offline/green). Then use
superpowers:finishing-a-development-branch. No live Burp/MCP smoke is required —
the gate + argv are fully covered by offline tests.
