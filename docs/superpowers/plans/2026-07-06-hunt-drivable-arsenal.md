# Hunt-Drivable Arsenal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the hunt agent drive a curated subset of the exploitation arsenal (nuclei, dalfox, ffuf, interactsh, sqlmap…) through a new MCP server that routes back through `arsenal/runner.py run_tool`, so a lead is confirmed/expanded by a purpose-built tool instead of hand-crafting every HTTP request — permissive enough that the agent reaches aggressive tools *when a lead needs it*, secure by **structural rails** rather than a human toggle.

**Architecture:** A thin FastMCP server (`agent/mcp/arsenal_mcp_server.py`) exposes one MCP tool per curated arsenal tool, generated from an in-module `EXPOSED` table. Each tool body calls a single `_run()` helper → `run_tool(...)`, adding no exec of its own, so the runner's fail-closed scope gate and egress threading are preserved by construction. Aggressive tools are **on by default** but wrapped in rails: an argument policy injects safe defaults and refuses destructive flags, a `justification` argument is required and audited, and the runner's `--confirm` gate stays as defense-in-depth. Output is bounded **inside the server** (`_summarize`) so a big scan can't balloon the transcript on either provider.

**Tech Stack:** Python 3, pytest, FastMCP (`mcp.server.fastmcp`, already a dependency — see `rag/mcp_server.py`). No new runtime deps.

## Global Constraints

- **Package rooting:** every module imports as `amaterasu.<sub>`. Run tests from INSIDE the repo: `python3 -m pytest agent/tests` (conftest.py roots imports; no PYTHONPATH). `python3 -m amaterasu.…` runtime commands run from the PARENT dir.
- **The wrapper never execs.** The only path to a tool is `arsenal.runner.run_tool`. No `subprocess`, no `docker exec` in the server. This keeps all runner safety invariants free.
- **Fail-closed scope.** `_run` passes `scope_file=os.environ["AMATERASU_SCOPE_FILE"]`. If unset the wrapper **refuses** (deny, never run bare). `run_tool`'s gate returns exit 126 / `scope_ok=False` / `ran=False` on an out-of-scope or missing target; `_default_scope_check` returns `False` when the scope file yields no domains.
- **Permissive + secure for aggressive tools (this is the design center).** Curated aggressive tools (currently `sqlmap`; any future exploit-class tool) are registered and callable by default — no human `AMATERASU_ARSENAL_CONFIRM` opt-in. Security is structural, not a gate the agent must beg past:
  1. **Argument rails** — the wrapper injects each aggressive tool's `safe_args` (e.g. sqlmap `--batch --level=1 --risk=1`) and **refuses** any call carrying a destructive flag from its `deny_flags` denylist (`--os-shell`, `--os-pwn`, `--os-cmd`, `--file-write`, `--file-dest`, `--dump-all`, `--all`, `--sql-shell`, `--priv-esc`). Right use is enforced by constraining WHAT the tool can do, not WHETHER it runs.
  2. **Required justification + audit** — an aggressive tool call must carry a non-empty `justification`; an empty one is refused. Every accepted aggressive call appends an `arsenal_aggressive{tool,target,justification}` audit record (best-effort, non-fatal).
  3. **Runner confirm as defense-in-depth** — aggressive tools keep `requires_confirmation: true` in `tools.yaml`; the wrapper passes `confirm=True` for the *vetted curated set only*, so a bare/manual `run_tool` still refuses (exit 125) and the two gates (rails + confirm) are independent.
  4. **Escape hatch** — `AMATERASU_ARSENAL_SAFE_MODE=1` reverts aggressive tools to human-in-the-loop (wrapper passes `confirm=False` → runner 125), for an ultra-cautious run. Default is permissive.
- **Hard-excluded, never in `EXPOSED`:** `msfconsole` (post-exploit), `fuxploider`/`multipart-mutator` (file-write/upload), and all recon/surface tools (subfinder, amass, dnsx, naabu, gau, s3scanner, cloud_enum, cloud-recon, dnsreaper, origin-ip-unmask, leaklens, httpx/httpx-fp — orchestrator-driven). These are out of the curated set entirely.
- **Allowlist is NOT enforced on the DeepSeek path.** `agent/deepseek/tools.py:76` (`self._allowed = allowed  # … not yet [enforced]`) + `:96` (`out += self._mcp.schemas()`): the DeepSeek executor (the DEFAULT provider) advertises **every** tool the bridge discovers, ignoring `allowed_tools`. So the rails above (server-side) are the real boundary on both providers; `DEFAULT_ALLOWED` (Task 5) is a Claude-path backstop + intent doc.
- **Output bounding cannot rely on the agent loop.** `cap_observation` (`TOOL_OBS_CAP_BYTES=2048`) runs only on the DeepSeek path; the Claude path pipes MCP results into `claude -p` uncapped. Bound inside `_summarize`.
- **Do not touch** the runner, scope gate, egress layer, container plumbing, or the confirm-or-die verdict core (except the single sanctioned additive `evidence_source` tag in Task 7).
- **Ordering dependency:** confirm-or-die W1→W2 has landed on `main` (merged 2026-07-06); `proof_check` and the 3-state verdict exist — Task 7 depends on them and they are present.

---

## File Structure

- `agent/mcp/arsenal_mcp_server.py` — **new.** `EXPOSED` curated table (with per-aggressive-tool `safe_args`/`deny_flags`), `_summarize`, `_apply_arg_policy`, `_confirm_allowed`, `_audit_aggressive`, `_run`, the per-tool registration loop, `registered_tool_names()`, `mcp.run()`. One responsibility: adapt `run_tool` to MCP with bounding + rails.
- `agent/mcp/amaterasu-mcp.json` — add the `arsenal` server entry.
- `agent/orchestrator.py` — export `AMATERASU_SCOPE_FILE` + `AMATERASU_EVENTS_FILE`; add curated names to the Claude allowlist build.
- `agent/provider.py` — extend `DEFAULT_ALLOWED` with the curated tool names (incl. sqlmap — permissive).
- `arsenal/tools.yaml` — `requires_confirmation: true` on `sqlmap` (defense-in-depth).
- `agent/orchestrator.py` `_hunt_body` + `agent/evidence.py` `gate` — Task 7's minimal arsenal-evidence tag.
- Tests under `agent/tests/`.

---

## Task 1: `_summarize` — bounded, structured tool result (server-side bound)

**Files:**
- Create: `agent/mcp/arsenal_mcp_server.py` (only `_summarize` + imports in this task)
- Test: `agent/tests/test_arsenal_mcp_summarize.py` (new)

**Interfaces:**
- Consumes: `amaterasu.arsenal.runner.ToolResult` (fields `tool, target, command, exit_code, stdout, stderr, duration_s, output_files, scope_ok, ran`); `amaterasu.agent.deepseek.tools.cap_observation(text, *, cap_bytes, head, tail) -> str`.
- Produces: `_summarize(name: str, res: ToolResult) -> dict` → `{tool, exit_code, ran, scope_ok, duration_s, finding_count: int|None, top: list[str], raw: str, raw_len: int}`. `raw` = `cap_observation(res.stdout or res.stderr)`; `raw_len` = pre-cap length. For `nuclei`/`dalfox`/`ffuf`: `finding_count` = non-empty stdout line count, `top` = first 5 non-empty lines; else `None`/`[]`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_arsenal_mcp_summarize.py
from amaterasu.arsenal.runner import ToolResult
from amaterasu.agent.mcp.arsenal_mcp_server import _summarize


def _res(**kw):
    base = dict(tool="nuclei", target="https://h", command="nuclei -u https://h",
                exit_code=0, stdout="", stderr="", duration_s=1.2,
                scope_ok=True, ran=True)
    base.update(kw)
    return ToolResult(**base)


def test_scanner_result_is_counted_and_topped():
    lines = "\n".join(f"[cve-2024-{i}] https://h/p{i}" for i in range(10))
    out = _summarize("nuclei", _res(stdout=lines))
    assert out["finding_count"] == 10
    assert len(out["top"]) == 5
    assert out["exit_code"] == 0 and out["ran"] is True and out["scope_ok"] is True


def test_non_scanner_has_no_count():
    out = _summarize("interactsh-client", _res(tool="interactsh-client", stdout="callback zz9 from 1.2.3.4"))
    assert out["finding_count"] is None and out["top"] == []
    assert "zz9" in out["raw"]


def test_large_output_is_bounded_but_len_preserved():
    big = "x" * 50_000
    out = _summarize("ffuf", _res(tool="ffuf", stdout=big))
    assert out["raw_len"] == 50_000
    assert len(out["raw"]) < 50_000
    assert "truncated" in out["raw"]


def test_refusal_result_surfaces_stderr():
    out = _summarize("nuclei", _res(exit_code=126, ran=False, scope_ok=False,
                                    stdout="", stderr="OUT OF SCOPE or missing --target: https://evil"))
    assert out["ran"] is False and out["scope_ok"] is False
    assert "OUT OF SCOPE" in out["raw"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_arsenal_mcp_summarize.py -v`
Expected: FAIL with `ModuleNotFoundError: amaterasu.agent.mcp.arsenal_mcp_server`.

- [ ] **Step 3: Create the module with `_summarize`**

```python
# agent/mcp/arsenal_mcp_server.py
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_arsenal_mcp_summarize.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/mcp/arsenal_mcp_server.py agent/tests/test_arsenal_mcp_summarize.py
git commit -m "feat(arsenal-mcp): server-side bounded _summarize for tool results"
```

---

## Task 2: `EXPOSED` table + arg rails + confirm + audit + `_run`

**Files:**
- Modify: `agent/mcp/arsenal_mcp_server.py`
- Test: `agent/tests/test_arsenal_mcp_run.py` (new)

**Interfaces:**
- Consumes: `run_tool(tool_name, target, extra_args=(), scope_file=None, confirm=False, *, egress="off", …) -> ToolResult`; `resolve_egress(None) -> str`.
- Produces:
  - `EXPOSED: dict[str, dict]` — `name → {"description", "aggressive": bool, "safe_args": list[str], "deny_flags": list[str]}` (`safe_args`/`deny_flags` empty for non-aggressive).
  - `_apply_arg_policy(name, args) -> tuple[list[str], str | None]` — `(effective_args, denial_reason_or_None)`. For aggressive tools: returns a denial if any arg matches a `deny_flag`; else injects `safe_args` not already present. Non-aggressive: returns args unchanged.
  - `_confirm_allowed(name) -> bool` — `True` for every curated tool by default; `False` for aggressive tools only when `AMATERASU_ARSENAL_SAFE_MODE=1`.
  - `_audit_aggressive(name, target, justification) -> None` — best-effort append of an `arsenal_aggressive` record to `AMATERASU_EVENTS_FILE` (non-fatal).
  - `_run(name, target, args, justification="") -> dict` — fail-closes on missing scope file; refuses an aggressive call with empty justification or a denied flag; audits accepted aggressive calls; calls `run_tool`; returns `_summarize`.
  - `run_tool` is patched at module scope so tests inject a fake (`m.run_tool = fake`).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_arsenal_mcp_run.py
import amaterasu.agent.mcp.arsenal_mcp_server as srv
from amaterasu.arsenal.runner import ToolResult


class _Spy:
    def __init__(self, res): self.res = res; self.kw = None
    def __call__(self, name, target, extra_args=(), scope_file=None,
                 confirm=False, **kw):
        self.kw = {"name": name, "target": target, "extra_args": extra_args,
                   "scope_file": scope_file, "confirm": confirm, **kw}
        return self.res


def _ok(name="nuclei"):
    return ToolResult(name, "https://h", "cmd", 0, stdout="[x] hit", ran=True, scope_ok=True)


def test_run_passes_scope_file_and_egress(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    spy = _Spy(_ok()); monkeypatch.setattr(srv, "run_tool", spy)
    out = srv._run("nuclei", "https://h", ["-t", "cves/"])
    assert spy.kw["scope_file"] == "/tmp/scope"
    assert spy.kw["egress"] == "proxy"
    assert spy.kw["extra_args"] == ("-t", "cves/")
    assert out["tool"] == "nuclei" and out["finding_count"] == 1


def test_run_refuses_when_scope_file_unset(monkeypatch):
    monkeypatch.delenv("AMATERASU_SCOPE_FILE", raising=False)
    called = {"n": 0}
    monkeypatch.setattr(srv, "run_tool", lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    out = srv._run("nuclei", "https://h", [])
    assert called["n"] == 0
    assert out["ran"] is False and "no scope" in out["raw"].lower()


def test_aggressive_default_on_with_confirm_and_rails(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    monkeypatch.delenv("AMATERASU_ARSENAL_SAFE_MODE", raising=False)
    spy = _Spy(_ok("sqlmap")); monkeypatch.setattr(srv, "run_tool", spy)
    out = srv._run("sqlmap", "https://h/?id=1", ["-p", "id"],
                   justification="confirmed error-based SQLi on id")
    assert spy.kw["confirm"] is True                       # vetted -> confirm granted
    ea = list(spy.kw["extra_args"])
    assert "--batch" in ea and "--level=1" in ea and "--risk=1" in ea  # safe defaults injected
    assert "-p" in ea and "id" in ea                       # caller args preserved


def test_aggressive_refuses_destructive_flag(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    called = {"n": 0}
    monkeypatch.setattr(srv, "run_tool", lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    out = srv._run("sqlmap", "https://h/?id=1", ["--os-shell"],
                   justification="try shell")
    assert called["n"] == 0                                # never reached the runner
    assert out["ran"] is False and "os-shell" in out["raw"]


def test_aggressive_refuses_empty_justification(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    called = {"n": 0}
    monkeypatch.setattr(srv, "run_tool", lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    out = srv._run("sqlmap", "https://h/?id=1", ["-p", "id"], justification="  ")
    assert called["n"] == 0 and out["ran"] is False
    assert "justification" in out["raw"].lower()


def test_safe_mode_reverts_aggressive_to_human_confirm(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    monkeypatch.setenv("AMATERASU_ARSENAL_SAFE_MODE", "1")
    spy = _Spy(_ok("sqlmap")); monkeypatch.setattr(srv, "run_tool", spy)
    srv._run("sqlmap", "https://h/?id=1", ["-p", "id"], justification="real lead")
    assert spy.kw["confirm"] is False                      # runner will refuse (125)


def test_aggressive_call_is_audited(monkeypatch, tmp_path):
    ev = tmp_path / "events.jsonl"
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    monkeypatch.setenv("AMATERASU_EVENTS_FILE", str(ev))
    monkeypatch.setattr(srv, "run_tool", _Spy(_ok("sqlmap")))
    srv._run("sqlmap", "https://h/?id=1", ["-p", "id"], justification="confirmed SQLi")
    import json as _j
    rec = _j.loads(ev.read_text().splitlines()[-1])
    assert rec["type"] == "arsenal_aggressive" and rec["tool"] == "sqlmap"
    assert rec["justification"] == "confirmed SQLi"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_arsenal_mcp_run.py -v`
Expected: FAIL (`EXPOSED`/`_run`/`_apply_arg_policy`/`_confirm_allowed` undefined).

- [ ] **Step 3: Add the table + policy + router**

Append to `agent/mcp/arsenal_mcp_server.py`:

```python
# --- curated exposure table (explicit, deterministic data — auditable at a glance) ---
# Chosen for "would a hunt agent drive this to confirm/expand a SPECIFIC lead?"
# Recon/surface + post-exploit + file-write tools are deliberately ABSENT.
# `aggressive` tools are on by default but railed: safe_args are injected, deny_flags
# are refused, a justification is required, and each accepted call is audited.
_SQLMAP_SAFE = ["--batch", "--level=1", "--risk=1"]
_SQLMAP_DENY = ["--os-shell", "--os-pwn", "--os-cmd", "--file-write", "--file-dest",
                "--file-read", "--dump-all", "--all", "--sql-shell", "--priv-esc",
                "--reg-add", "--reg-del"]

EXPOSED: dict[str, dict] = {
    # confirm-a-lead (non-aggressive: active/passive scanners, no rails needed)
    "nuclei":            {"description": "Run targeted nuclei templates against ONE url to confirm a fingerprinted CVE/misconfig lead; returns matched-template lines as proof.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "dalfox":            {"description": "Confirm XSS on a specific param/url — returns the reflected context/PoC.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "xsstrike":          {"description": "Alternate XSS fuzzer for WAF/context cases dalfox misses.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "byp4xx":            {"description": "Attempt 403/401 bypass techniques on ONE forbidden path (auth-bypass lead confirmation).", "aggressive": False, "safe_args": [], "deny_flags": []},
    "jwt_tool":          {"description": "Analyze/attack a captured JWT (alg confusion, weak key) for auth-bypass/ATO.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "interactsh-client": {"description": "Start an OOB callback listener — the canonical deterministic proof for BLIND ssrf/rce/xxe (did my payload call back).", "aggressive": False, "safe_args": [], "deny_flags": []},
    "response-differ":   {"description": "Compare a baseline vs a payload response (status/len/time/similarity) — deterministic diff proof.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "sspp-probe":        {"description": "Probe for server-side prototype pollution (status-510/behavioral tell) on ONE endpoint.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "cspt-finder":       {"description": "Find client-side path-traversal reflection on ONE url.", "aggressive": False, "safe_args": [], "deny_flags": []},
    # expand-a-lead
    "ffuf":              {"description": "Content/endpoint discovery on a promising path (NOT bulk recon — one lead).", "aggressive": False, "safe_args": [], "deny_flags": []},
    "katana":            {"description": "Crawl ONE app to enumerate endpoints/params for a lead.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "arjun":             {"description": "Discover hidden parameters on a specific endpoint (feeds IDOR/injection).", "aggressive": False, "safe_args": [], "deny_flags": []},
    "linkfinder":        {"description": "Extract endpoints from a specific JS file the agent found.", "aggressive": False, "safe_args": [], "deny_flags": []},
    # aggressive: exploit-class. On by default, railed. `justification` REQUIRED.
    "sqlmap":            {"description": "Confirm/exploit SQLi on a specific injectable param. Aggressive: pass a `justification` (why this lead needs it). Runs enumeration-safe (--batch --level=1 --risk=1); destructive flags (--os-shell/--dump-all/…) are refused.", "aggressive": True, "safe_args": _SQLMAP_SAFE, "deny_flags": _SQLMAP_DENY},
}


def _apply_arg_policy(name: str, args) -> tuple[list[str], str | None]:
    """For aggressive tools: refuse a destructive flag, else inject safe defaults.
    Non-aggressive: pass args through. Returns (effective_args, denial_or_None)."""
    args = list(args or ())
    meta = EXPOSED.get(name, {})
    if not meta.get("aggressive"):
        return args, None
    lowered = [a.lower() for a in args]
    for bad in meta.get("deny_flags", []):
        if any(tok == bad or tok.startswith(bad + "=") for tok in lowered):
            return args, (f"refused: destructive flag '{bad}' is not permitted for "
                          f"{name} — this wrapper runs {name} in confirm/enumeration "
                          "mode only")
    eff = list(args)
    present = set(lowered)
    for sa in meta.get("safe_args", []):
        key = sa.split("=", 1)[0].lower()
        if sa.lower() not in present and not any(t.split("=", 1)[0] == key for t in lowered):
            eff.append(sa)
    return eff, None


def _confirm_allowed(name: str) -> bool:
    """Whether _run passes confirm=True. Non-aggressive: always. Aggressive: True by
    default (vetted, railed); False only under AMATERASU_ARSENAL_SAFE_MODE=1, which
    reverts to human-in-the-loop (runner refuses with exit 125)."""
    if not EXPOSED.get(name, {}).get("aggressive"):
        return True
    return os.environ.get("AMATERASU_ARSENAL_SAFE_MODE") != "1"


def _audit_aggressive(name: str, target, justification: str) -> None:
    """Best-effort append of an audit record for a heavy call. Never fatal."""
    path = os.environ.get("AMATERASU_EVENTS_FILE")
    if not path:
        return
    rec = {"type": "arsenal_aggressive", "tool": name, "target": target,
           "justification": (justification or "")[:200],
           "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def _deny(name: str, reason: str) -> dict:
    """A structured refusal shaped like a _summarize dict so the agent sees why."""
    return {"tool": name, "exit_code": 126, "ran": False, "scope_ok": False,
            "duration_s": 0.0, "finding_count": None, "top": [], "raw": reason,
            "raw_len": len(reason)}


def _run(name: str, target, args, justification: str = "") -> dict:
    """The single runner call site for every exposed MCP tool. Fail-closed on scope;
    aggressive tools require a justification and pass the arg policy first."""
    scope_file = os.environ.get("AMATERASU_SCOPE_FILE")
    if not scope_file:
        return _deny(name, "refused: no scope file (AMATERASU_SCOPE_FILE unset) — "
                           "the wrapper will not run a tool without a scope gate")
    meta = EXPOSED.get(name, {})
    if meta.get("aggressive") and not (justification or "").strip():
        return _deny(name, f"refused: {name} is aggressive — pass a non-empty "
                           "`justification` describing the lead that needs it")
    eff_args, denial = _apply_arg_policy(name, args)
    if denial:
        return _deny(name, denial)
    if meta.get("aggressive"):
        _audit_aggressive(name, target, justification)
    res = run_tool(name, target, tuple(eff_args), scope_file=scope_file,
                   confirm=_confirm_allowed(name), egress=resolve_egress(None))
    return _summarize(name, res)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_arsenal_mcp_run.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/mcp/arsenal_mcp_server.py agent/tests/test_arsenal_mcp_run.py
git commit -m "feat(arsenal-mcp): EXPOSED table + aggressive arg-rails + justification + audit + fail-closed _run"
```

---

## Task 3: Register the MCP tools (all curated; aggressive carry a justification arg)

**Files:**
- Modify: `agent/mcp/arsenal_mcp_server.py`
- Test: `agent/tests/test_arsenal_mcp_registration.py` (new)

**Interfaces:**
- Consumes: `FastMCP` (`mcp.server.fastmcp`); `mcp.add_tool(fn, name=..., description=...)` (verified present).
- Produces:
  - one MCP tool per `EXPOSED` entry (aggressive included — permissive), named `arsenal_<name-with-underscores>`.
  - non-aggressive signature `(target: str, args: list[str] | None = None)`; aggressive signature `(target: str, justification: str, args: list[str] | None = None)` so the LLM is prompted to supply the justification.
  - `registered_tool_names() -> list[str]`; `mcp.run()` under `__main__`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_arsenal_mcp_registration.py
import amaterasu.agent.mcp.arsenal_mcp_server as srv


def test_all_curated_tools_registered_incl_aggressive():
    names = set(srv.registered_tool_names())
    assert "arsenal_nuclei" in names
    assert "arsenal_response_differ" in names       # dash -> underscore
    assert "arsenal_sqlmap" in names                # aggressive is ON by default


def test_aggressive_tool_advertises_justification_param():
    import asyncio
    tools = {t.name: t for t in asyncio.run(srv.mcp.list_tools())}
    schema = tools["arsenal_sqlmap"].inputSchema
    assert "justification" in schema.get("properties", {})
    assert "justification" in schema.get("required", [])
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_arsenal_mcp_registration.py -v`
Expected: FAIL (`registered_tool_names`/`mcp` not defined).

- [ ] **Step 3: Add the FastMCP instance + registration loop**

Near the top of the module (after imports):

```python
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("amaterasu-arsenal")
```

At the bottom (after `_run`):

```python
def _mcp_name(tool_name: str) -> str:
    return "arsenal_" + tool_name.replace("-", "_")


def _make_tool(tool_name: str, aggressive: bool):
    if aggressive:
        # justification is a required positional -> FastMCP marks it `required`, so
        # the LLM must state why the lead needs an exploit-class tool.
        def _tool(target: str, justification: str, args: list[str] | None = None) -> dict:
            return _run(tool_name, target, args, justification=justification)
        return _tool

    def _tool(target: str, args: list[str] | None = None) -> dict:
        return _run(tool_name, target, args)
    return _tool


def _register_all() -> None:
    for name, meta in EXPOSED.items():
        mcp.add_tool(_make_tool(name, bool(meta.get("aggressive"))),
                     name=_mcp_name(name), description=meta["description"])


_register_all()


def registered_tool_names() -> list[str]:
    """Names of registered MCP tools (tests; FastMCP API may vary)."""
    import asyncio
    return [t.name for t in asyncio.run(mcp.list_tools())]


if __name__ == "__main__":
    mcp.run()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_arsenal_mcp_registration.py -v`
Expected: PASS. (If `inputSchema` names the required list differently in this FastMCP version, adjust the assertion to the actual key — inspect one tool via `asyncio.run(srv.mcp.list_tools())[0].inputSchema` first.)

- [ ] **Step 5: Server starts + advertises over real stdio (smoke)**

Run (from the PARENT import root):
```bash
cd /home/lucas/projects/bug-bounty && AMATERASU_SCOPE_FILE=/tmp/x printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' \
 '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
 | timeout 20 python3 -m amaterasu.agent.mcp.arsenal_mcp_server | grep -o 'arsenal_sqlmap' | head -1
```
Expected: prints `arsenal_sqlmap` (server answered `tools/list` over stdio exactly as the DeepSeek `McpStdioSession` bridge drives it).

- [ ] **Step 6: Commit**

```bash
git add agent/mcp/arsenal_mcp_server.py agent/tests/test_arsenal_mcp_registration.py
git commit -m "feat(arsenal-mcp): per-tool registration (aggressive default-on w/ required justification)"
```

---

## Task 4: Register `arsenal` server + export scope/events env

**Files:**
- Modify: `agent/mcp/amaterasu-mcp.json`
- Modify: `agent/orchestrator.py` (env exports in `main()` ~957; events-file export in `run()` where `elog` is built)
- Test: `agent/tests/test_orchestrator_scope_env.py` (new)

**Interfaces:**
- Consumes: `AMATERASU_SCOPE_FILE` in `_run`; `AMATERASU_EVENTS_FILE` in `_audit_aggressive`.
- Produces: `amaterasu-mcp.json` `mcpServers.arsenal`; `main()` sets `AMATERASU_SCOPE_FILE=args.scope`; `run()` sets `AMATERASU_EVENTS_FILE` to the apex `events.jsonl` path (so the server's audit lands in the same stream `cost_report`/dashboard read).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_orchestrator_scope_env.py
import json, os
from pathlib import Path


def test_mcp_bundle_registers_arsenal():
    reg = json.loads(Path("agent/mcp/amaterasu-mcp.json").read_text())
    a = reg["mcpServers"]["arsenal"]
    assert a["command"] == "python3"
    assert a["args"] == ["-m", "amaterasu.agent.mcp.arsenal_mcp_server"]


def test_main_exports_scope_file(monkeypatch, tmp_path):
    import amaterasu.agent.orchestrator as orch
    monkeypatch.setattr(orch, "run", lambda *a, **k: orch.Apex.__new__(orch.Apex))
    monkeypatch.setattr(orch, "_read_scope", lambda s: ["*.h.com"])
    monkeypatch.setattr(orch, "_read_out_scope", lambda s: [])
    monkeypatch.setattr(orch, "_read_context", lambda s: "")
    scope = str(tmp_path / "scope"); Path(scope).write_text("h.com\n")
    try:
        orch.main(["h.com", "--scope", scope, "--mock", "--phases", "recon"])
    except SystemExit:
        pass
    assert os.environ.get("AMATERASU_SCOPE_FILE") == scope
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator_scope_env.py -v`
Expected: FAIL — no `arsenal` key; `AMATERASU_SCOPE_FILE` never set.

- [ ] **Step 3: Add the server entry**

In `agent/mcp/amaterasu-mcp.json`, add to `mcpServers` after `burp` (add a comma after `burp`'s closing brace):

```json
    "arsenal": {
      "command": "python3",
      "args": ["-m", "amaterasu.agent.mcp.arsenal_mcp_server"]
    }
```

- [ ] **Step 4: Export scope file (main) + events file (run)**

In `main()` beside the existing export (~957):

```python
    os.environ["AMATERASU_EGRESS"] = args.egress
    os.environ["AMATERASU_SCOPE_FILE"] = args.scope  # arsenal-mcp fail-closes without this
```

In `run()`, right after the `EventLog`/`elog` is constructed for the apex, add:

```python
    os.environ["AMATERASU_EVENTS_FILE"] = str(apex.dir / "events.jsonl")  # arsenal audit sink
```

(Use whatever the apex-dir attribute is at that point — grep `events.jsonl` / the `EventLog(` construction in `run()` and mirror its path. If `run()` builds `elog = EventLog(apex.dir)`, the file is `apex.dir / "events.jsonl"`.)

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest agent/tests/test_orchestrator_scope_env.py agent/tests/test_arsenal_mcp_registration.py -v`
Expected: PASS. (If the `main()` stub is brittle vs the real parser, assert only that `AMATERASU_SCOPE_FILE` is set after a `--mock --phases recon` call.)

- [ ] **Step 6: Commit**

```bash
git add agent/mcp/amaterasu-mcp.json agent/orchestrator.py agent/tests/test_orchestrator_scope_env.py
git commit -m "feat(arsenal-mcp): register server + export AMATERASU_SCOPE_FILE/EVENTS_FILE"
```

---

## Task 5: Extend `DEFAULT_ALLOWED` (Claude-path backstop, includes sqlmap)

**Files:**
- Modify: `agent/provider.py` (`DEFAULT_ALLOWED`, ~35)
- Test: `agent/tests/test_provider_allowlist.py` (new)

**Interfaces:**
- Consumes: `EXPOSED` + `_mcp_name` (test asserts parity, so the allowlist can't drift from the table).
- Produces: `DEFAULT_ALLOWED` contains `mcp__arsenal__<mcp_name>` for **every** exposed tool (aggressive included — the design is permissive; the rails, not the allowlist, are the security boundary).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_provider_allowlist.py
from amaterasu.agent.provider import DEFAULT_ALLOWED
from amaterasu.agent.mcp.arsenal_mcp_server import EXPOSED, _mcp_name


def test_default_allowed_covers_every_exposed_tool():
    want = {f"mcp__arsenal__{_mcp_name(n)}" for n in EXPOSED}
    assert want <= set(DEFAULT_ALLOWED)         # incl. aggressive (permissive)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_provider_allowlist.py -v`
Expected: FAIL (no `mcp__arsenal__*` names yet).

- [ ] **Step 3: Extend `DEFAULT_ALLOWED`**

In `agent/provider.py`:

```python
DEFAULT_ALLOWED = ["Bash(curl:*)", "Bash(python3:*)", "Bash(jq:*)",
                   "Bash(tooling/browser-use/run.sh:*)",
                   "mcp__rag__rag_search", "mcp__hackerone__*", "mcp__burp__*",
                   # curated arsenal — permissive by design; the server's arg-rails +
                   # required justification + audit are the security boundary, not
                   # this list (the DeepSeek path ignores it entirely).
                   "mcp__arsenal__arsenal_nuclei", "mcp__arsenal__arsenal_dalfox",
                   "mcp__arsenal__arsenal_xsstrike", "mcp__arsenal__arsenal_byp4xx",
                   "mcp__arsenal__arsenal_jwt_tool",
                   "mcp__arsenal__arsenal_interactsh_client",
                   "mcp__arsenal__arsenal_response_differ",
                   "mcp__arsenal__arsenal_sspp_probe",
                   "mcp__arsenal__arsenal_cspt_finder",
                   "mcp__arsenal__arsenal_ffuf", "mcp__arsenal__arsenal_katana",
                   "mcp__arsenal__arsenal_arjun", "mcp__arsenal__arsenal_linkfinder",
                   "mcp__arsenal__arsenal_sqlmap"]
```

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_provider_allowlist.py agent/tests -q`
Expected: PASS (whole agent suite green; additions are additive).

- [ ] **Step 5: Commit**

```bash
git add agent/provider.py agent/tests/test_provider_allowlist.py
git commit -m "feat(arsenal-mcp): all curated arsenal names in DEFAULT_ALLOWED (Claude-path backstop)"
```

---

## Task 6: sqlmap defense-in-depth — `tools.yaml requires_confirmation`

**Files:**
- Modify: `arsenal/tools.yaml` (`sqlmap` → `requires_confirmation: true`)
- Test: `agent/tests/test_arsenal_mcp_sqlmap.py` (new)

**Interfaces:**
- Consumes: `_confirm_allowed` (Task 2) + the runner confirm gate.
- Produces: with `requires_confirmation: true`, a bare/manual `run_tool("sqlmap", confirm=False)` is refused (exit 125) — the independent second gate under the wrapper's `confirm=True`. Confirms the "two gates must both open" property: server rails + runner confirm.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_arsenal_mcp_sqlmap.py
from amaterasu.arsenal.registry import load_registry, index_by_name
from amaterasu.arsenal.runner import run_tool


def test_sqlmap_requires_confirmation_in_registry():
    assert index_by_name(load_registry())["sqlmap"].get("requires_confirmation") is True


def test_runner_refuses_sqlmap_without_confirm():
    res = run_tool("sqlmap", "https://h.com", (), confirm=False,
                   scope_check=lambda t, s=None: True, egress="proxy",
                   exec_fn=lambda *a, **k: (0, "", ""))
    assert res.exit_code == 125 and res.ran is False


def test_runner_runs_sqlmap_with_confirm():
    res = run_tool("sqlmap", "https://h.com", (), confirm=True,
                   scope_check=lambda t, s=None: True, egress="proxy",
                   exec_fn=lambda *a, **k: (0, "injectable", ""))
    assert res.ran is True and res.exit_code == 0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_arsenal_mcp_sqlmap.py -v`
Expected: FAIL — `requires_confirmation` absent/False; runner does not return 125.

- [ ] **Step 3: Set the confirmation flag**

In `arsenal/tools.yaml`, on the `sqlmap` entry, add:

```yaml
    requires_confirmation: true
```

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_arsenal_mcp_sqlmap.py -v`
Expected: PASS. The wrapper's `_confirm_allowed("sqlmap")` returns `True` by default, so the agent path opens both gates; a manual `run_tool` without `confirm` stays refused.

- [ ] **Step 5: Commit**

```bash
git add arsenal/tools.yaml agent/tests/test_arsenal_mcp_sqlmap.py
git commit -m "feat(arsenal-mcp): sqlmap requires_confirmation in tools.yaml (defense-in-depth 2nd gate)"
```

---

## Task 7: Arsenal result as `response` evidence for a `confirmed` verdict

**Files:**
- Modify: `agent/orchestrator.py` (`_hunt_body` return-instructions)
- Modify: `agent/evidence.py` (`gate` — additive `evidence_source` provenance tag only)
- Test: `agent/tests/test_evidence.py` (extend); `agent/tests/test_hunt_body_arsenal.py` (new)

**Interfaces:**
- Consumes: confirm-or-die `gate(cand, in_scope_host, *, proof_check=None) -> {verdict, evidence_source, reason}` + `proof_check(cand)` (landed on `main`). `proof_check` already checks `cand["proof_note"]` markers against `cand["response"]` — an arsenal result in `response` verifies with NO gate-core change.
- Produces:
  - `_hunt_body` tells the agent it may drive `mcp__arsenal__arsenal_*` tools and attach a tool's output as the candidate's `response` (marker in `proof_note`, tool name in `evidence_tool`).
  - `gate` sets `evidence_source = "arsenal:<tool>"` when the accepted candidate carries `evidence_tool` (provenance label only; verdict/reason logic unchanged).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_evidence.py  (add)
from amaterasu.agent.evidence import gate

IN = lambda h: h == "h"
REQ = "GET / HTTP/1.1\nHost: h"


def test_arsenal_evidence_source_tagged():
    cand = {"vuln_class": "ssrf", "request": REQ,
            "response": "callback zz9 received from 10.0.0.5",
            "proof_note": "interactsh callback `zz9`",
            "evidence_tool": "interactsh-client"}
    out = gate(cand, IN, proof_check=lambda c: True)
    assert out["verdict"] == "candidate"
    assert out["evidence_source"] == "arsenal:interactsh-client"


def test_no_evidence_tool_keeps_existing_source():
    cand = {"vuln_class": "ssrf", "request": REQ, "response": "root:x:0:0",
            "proof_note": "`root:x:0:0`"}
    out = gate(cand, IN, proof_check=lambda c: True)
    assert out["evidence_source"] == "proof"      # unchanged
```

```python
# agent/tests/test_hunt_body_arsenal.py
from amaterasu.agent.orchestrator import _hunt_body


def test_hunt_body_mentions_arsenal_tools():
    body = _hunt_body({"url": "https://h/", "host": "h", "param": "",
                       "vuln_class": "ssrf", "seed": None, "case": "suspected"}, [])
    assert "mcp__arsenal__" in body
    assert "response" in body and "proof_note" in body
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_evidence.py agent/tests/test_hunt_body_arsenal.py -v`
Expected: FAIL — `gate` emits no `arsenal:*`; `_hunt_body` has no arsenal text.

- [ ] **Step 3: Tag arsenal provenance in `gate`**

In `agent/evidence.py` `gate`, after the probe/scope checks and before the proof_check block, add:

```python
    ev_tool = str(cand.get("evidence_tool") or "").strip()
    def _src(default):   # arsenal provenance wins as a LABEL; verdict logic unchanged
        return f"arsenal:{ev_tool}" if ev_tool else default
```

Replace the two accept returns:

```python
        if verdict is True:
            return out("candidate", _src("proof"), "")
        ...
    return out("candidate", _src("self"), "")
```

(Demote/hypothesis returns untouched — provenance is labeled only on acceptance.)

- [ ] **Step 4: Add arsenal instructions to `_hunt_body`**

In `agent/orchestrator.py` `_hunt_body`, beside the existing verdict-schema text:

```python
            "You also have the curated arsenal via MCP: mcp__arsenal__arsenal_"
            "<tool> (nuclei, dalfox, ffuf, katana, arjun, interactsh-client, "
            "response-differ, byp4xx, jwt_tool, linkfinder, xsstrike, sspp-probe, "
            "cspt-finder, and sqlmap). Drive one to CONFIRM or EXPAND a specific "
            "lead instead of hand-crafting every request. Aggressive tools "
            "(sqlmap) need a `justification` arg and run enumeration-safe — "
            "destructive flags are refused. When a tool's output IS your proof "
            "(a nuclei match, an interactsh callback, a response-differ diff, an "
            "sqlmap injectable confirmation), attach that output as the finding's "
            "`response`, put the observed marker in `proof_note`, and name the "
            "tool in `evidence_tool`. "
```

- [ ] **Step 5: Run the agent suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (additive).

- [ ] **Step 6: Commit**

```bash
git add agent/evidence.py agent/orchestrator.py agent/tests/test_evidence.py agent/tests/test_hunt_body_arsenal.py
git commit -m "feat(arsenal-mcp): arsenal output as confirmed-verdict response evidence + provenance tag"
```

---

## Task 8: `--mock` end-to-end smoke

**Files:** None (verification only)

- [ ] **Step 1: Full suite**

Run: `python3 -m pytest agent/tests {arsenal,rag}/tests -q`
Expected: PASS (no regressions across agent + arsenal + rag).

- [ ] **Step 2: Mock pipeline does not crash with the new server registered**

Run (from the PARENT dir):
```bash
cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.agent.orchestrator example.com \
  --scope amaterasu/targets/example.com --mock --phases recon,fingerprint,triage,hunt
```
Expected: EXIT 0. `--mock` never spawns the MCP bundle (FakeProvider), so this proves the new `amaterasu-mcp.json` + orchestrator env exports don't break startup.

- [ ] **Step 3:** No code change unless Step 1/2 surfaced a fix.

---

## Self-Review

**Spec coverage:**
- Goal 1 (MCP server routing through `run_tool`) → Task 2/3. ✓
- Goal 2 (allowlist extended, both providers) → Task 5 + Global Constraint (server rails are the real DeepSeek boundary). ✓
- Goal 3 (output bounded in server) → Task 1. ✓
- Goal 4 (arsenal result attachable as `response` for `proof_check`) → Task 7. ✓
- Safety layer 1 (fail-closed scope) → Task 2 `_run` + Task 4 export. ✓
- Safety layer 2 (RoE) → unchanged; destructive tools hard-excluded; aggressive railed. ✓
- Safety layer 3 (post-PoC audit) → unchanged; arsenal results flow through it. ✓
- `--confirm` gate → Task 2 `_confirm_allowed` + Task 6 `tools.yaml`. ✓
- Egress threading → Task 2 (`resolve_egress(None)`, no `allow_bare`). ✓
- Per-tool from curated table → Task 3. ✓
- Registration in `amaterasu-mcp.json` → Task 4. ✓
- Rollout steps 2–4 covered; step 5 (second tranche h1-*/upload tools) out of scope by design. ✓

**User directive — "permissive + secure, use aggressive tools when needed":**
- Permissive: every curated aggressive tool (sqlmap) is registered + allowlisted + `confirm=True` by default; the agent reaches it whenever a lead warrants, no human toggle (Tasks 2/3/5).
- Secure by structure: arg-rails inject safe defaults + refuse destructive flags; a `justification` is required and audited; the runner confirm gate is an independent second lock; destructive tools are excluded entirely; `AMATERASU_ARSENAL_SAFE_MODE=1` is an escape hatch (Task 2/6). ✓

**Placeholder scan:** no TBD/TODO; every code step shows code. Task 4 Step 4 tells the implementer to mirror the real `EventLog(apex.dir)` path (grepped, not guessed).

**Type consistency:** `_summarize(name,res)->dict` shape identical Tasks 1/2/3. `_run(name,target,args,justification="")->dict` identical Tasks 2/3. `_apply_arg_policy(name,args)->(list,str|None)` Task 2. `_confirm_allowed(name)->bool` Tasks 2/6. `_mcp_name` identical Tasks 3/5. `EXPOSED` schema (`{description,aggressive,safe_args,deny_flags}`) consistent Tasks 2/3/5. `gate(...)->{verdict,evidence_source,reason}` matches landed confirm-or-die (Task 7).

**Deviations from spec (deliberate, called out):**
1. **Aggressive tools are permissive-by-default with structural rails**, replacing the spec's human `AMATERASU_ARSENAL_CONFIRM=1` opt-in — per the user's explicit "allow aggressive tools, right use when needed." Security moved from a toggle to arg-rails + justification + audit + runner-confirm, effective on both providers (the DeepSeek path ignores the allowlist).
2. **Uniform `(target, args)` / `(target, justification, args)` signatures** instead of a bespoke per-tool arg schema — per-tool NAME + description still give discoverability; a tailored schema per tool is deferred (YAGNI).
3. **`sqlmap` needed a `tools.yaml` fix** (`requires_confirmation: true`) the spec didn't anticipate — Task 6.

**Known follow-ups (runtime measurements, not blockers):**
- Success criterion 1: an `mcp__arsenal__` `tool_call` event appears on a live tiktok-core slice.
- Criterion 5: a `confirmed` verdict carries arsenal-produced `response` passing `proof_check`.
- Criterion 6: mean `mcp__burp__send_http1_request` per confirmed lead drops vs the 5,137 baseline.
- Ops check: confirm `arsenal_aggressive` audit records land in `events.jsonl` on a live run and surface in `cost_report` (add a small `cost_report` section for them if useful).
These need a live container + real slice; run after Tasks 1–8 land.

---

**Plan complete.** Covers the spec's Rollout steps 2–4, reworked to a permissive-but-railed aggressive-tool policy per the user's directive. Second-tranche tools and the live-slice validation are out of scope by design.
