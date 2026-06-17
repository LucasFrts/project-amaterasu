# amaterasu Agent Orchestrator Spine (A4a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the standalone CLI orchestrator that drives an impact-first phase machine (scope→recon→rank→analyst→hunt→validate→report) over a two-level file blackboard, dispatching specialized agents behind a pluggable LLM provider.

**Architecture:** Fork the proven `Claude-BugHunter/engine` philosophy into `amaterasu/agent/`: deterministic control flow (blackboard, scope, rank, analyst-RAG, dedup) with an LLM only for hunt/validate/report. All external dependencies (LLM provider, A3 runner, C `query`) are injected so the whole flow runs offline under `--mock` with fakes.

**Tech Stack:** Python 3.10, reuses `amaterasu.rag.query` (C), `amaterasu.arsenal.runner` (A3), `claude-bug-bounty/tools/scope_checker.py` (loaded by path), `pytest`.

**Conventions:**
- `from __future__ import annotations` atop every module.
- `python3`; pytest via `python3 -m pytest`. Run from repo root.
- Branch `amaterasu/agent-orchestrator` (has A1/A2/A3/C). Do NOT branch.
- Unit tests inject fakes — NO `claude -p`, NO Docker, NO embedding model, NO network.

---

### Task 1: Package skeleton + config + LLM provider

**Files:**
- Create: `amaterasu/agent/__init__.py`, `amaterasu/agent/tests/__init__.py`
- Create: `amaterasu/agent/config.py`
- Create: `amaterasu/agent/provider.py`
- Test: `amaterasu/agent/tests/test_provider.py`
- Modify: `.gitignore`

- [ ] **Step 1: Package init + config + gitignore**

`amaterasu/agent/__init__.py`:
```python
"""amaterasu agent orchestrator spine (sub-project A4a)."""
```
`amaterasu/agent/tests/__init__.py`: empty.

Create `amaterasu/agent/config.py`:
```python
"""Constants for the amaterasu agent orchestrator."""
from __future__ import annotations

from pathlib import Path

TARGETS_DIR = Path("targets")
PHASES = ["recon", "rank", "analyst", "hunt", "validate", "report"]
DEFAULT_MODEL = "claude-sonnet-4-6"
DEFAULT_PROVIDER = "claude-code"
MAX_HUNTS = 8
HUNT_TIMEOUT = 600
SCOPE_CHECKER = Path("claude-bug-bounty/tools/scope_checker.py")
```

Append to `.gitignore`:
```
# amaterasu agent engagement data (per-target, like program folders)
targets/
```

- [ ] **Step 2: Write the failing tests**

Create `amaterasu/agent/tests/test_provider.py`:
```python
from amaterasu.agent import provider as prov
from amaterasu.agent.provider import ClaudeCodeProvider, FakeProvider


def test_fake_provider_returns_canned_and_records_calls():
    p = FakeProvider(["resp-1", "resp-2"])
    assert p.complete("prompt-a", model="m", max_turns=1, timeout=1, tools_on=False) == "resp-1"
    assert p.complete("prompt-b", model="m", max_turns=1, timeout=1, tools_on=False) == "resp-2"
    assert p.calls == ["prompt-a", "prompt-b"]


def test_fake_provider_default_when_exhausted():
    p = FakeProvider([])
    out = p.complete("x", model="m", max_turns=1, timeout=1, tools_on=False)
    assert "```json" in out                       # safe empty json default


def test_claude_provider_builds_argv_and_parses_result(monkeypatch):
    captured = {}

    class _CP:
        def __init__(self, rc, out):
            self.returncode, self.stdout, self.stderr = rc, out, ""

    def fake_run(cmd, capture_output, text, timeout):
        captured["cmd"] = cmd
        import json
        return _CP(0, json.dumps({"result": "AGENT OUTPUT", "num_turns": 3}))

    monkeypatch.setattr(prov.subprocess, "run", fake_run)
    out = ClaudeCodeProvider().complete("do it", model="claude-sonnet-4-6",
                                        max_turns=5, timeout=30, tools_on=False)
    assert out == "AGENT OUTPUT"
    assert captured["cmd"][0] == "claude" and "-p" in captured["cmd"]
    assert "--model" in captured["cmd"] and "claude-sonnet-4-6" in captured["cmd"]
    assert "--disable-slash-commands" in captured["cmd"]   # tools_on False


def test_claude_provider_timeout_returns_empty(monkeypatch):
    def boom(*a, **k):
        raise prov.subprocess.TimeoutExpired(cmd="claude", timeout=1)
    monkeypatch.setattr(prov.subprocess, "run", boom)
    assert ClaudeCodeProvider().complete("x", model="m", max_turns=1, timeout=1, tools_on=False) == ""
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_provider.py -v`
Expected: FAIL `ModuleNotFoundError: No module named 'amaterasu.agent.provider'`

- [ ] **Step 4: Write `provider.py`**

Create `amaterasu/agent/provider.py`:
```python
"""Pluggable LLM provider — decouples the orchestrator from claude -p."""
from __future__ import annotations

import json
import subprocess
from typing import Protocol


class LLMProvider(Protocol):
    def complete(self, prompt: str, *, model: str, max_turns: int,
                 timeout: int, tools_on: bool) -> str: ...


class ClaudeCodeProvider:
    """Default provider — headless `claude -p`. Returns the agent's result text."""

    def complete(self, prompt: str, *, model: str = "claude-sonnet-4-6",
                 max_turns: int = 40, timeout: int = 600, tools_on: bool = False) -> str:
        cmd = ["claude", "-p", prompt,
               "--permission-mode", "bypassPermissions",
               "--max-turns", str(max_turns), "--model", model,
               "--output-format", "json"]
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


class FakeProvider:
    """Test/--mock provider: returns canned responses, records prompts."""

    def __init__(self, responses: list[str] | None = None):
        self._responses = list(responses or [])
        self.calls: list[str] = []

    def complete(self, prompt: str, *, model="", max_turns=0, timeout=0, tools_on=False) -> str:
        self.calls.append(prompt)
        if self._responses:
            return self._responses.pop(0)
        return "```json\n{}\n```"
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_provider.py -v`
Expected: PASS (4 passed)

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/agent/__init__.py amaterasu/agent/tests/__init__.py \
        amaterasu/agent/config.py amaterasu/agent/provider.py \
        amaterasu/agent/tests/test_provider.py .gitignore
git commit -m "feat(agent): package skeleton, config, pluggable LLM provider"
```

---

### Task 2: Two-level blackboard

**Files:**
- Create: `amaterasu/agent/blackboard.py`
- Test: `amaterasu/agent/tests/test_blackboard.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/agent/tests/test_blackboard.py`:
```python
from amaterasu.agent.blackboard import Apex


def test_apex_init_and_resume(tmp_path):
    a = Apex(tmp_path / "petiko.com")
    a.state["scope"] = {"in": ["*.petiko.com"], "out": []}
    a.set_phase("recon")
    # resume: a fresh Apex on the same dir reloads state
    b = Apex(tmp_path / "petiko.com")
    assert b.state["phase"] == "recon"
    assert b.state["scope"]["in"] == ["*.petiko.com"]


def test_add_subdomain_and_intel_dedup(tmp_path):
    a = Apex(tmp_path / "t")
    a.add_subdomain("box.t.com", live=True, tech=["Grafana 8.3.0"])
    a.add_subdomain("box.t.com", live=True, tech=["Grafana 8.3.0"])     # dup
    assert len(a.state["subdomains"]) == 1
    a.add_intel({"target": "Grafana 8.3.0", "cve": "CVE-2021-43798", "skill": "lfi"})
    a.add_intel({"target": "Grafana 8.3.0", "cve": "CVE-2021-43798", "skill": "lfi"})  # dup
    assert len(a.state["intel"]) == 1


def test_subdomain_surface_tested_candidate_confirm(tmp_path):
    a = Apex(tmp_path / "t")
    sd = a.subdomain("box.t.com")
    sd.add_surface([{"url": "u", "param": "id", "vuln_class": "idor", "impact_tier": 2}])
    sd.add_surface([{"url": "u", "param": "id", "vuln_class": "idor", "impact_tier": 2}])  # dup
    assert len(sd.state["surface"]) == 1
    sd.mark_tested("u|id|idor")
    assert sd.is_tested("u|id|idor")
    sd.add_candidate({"vuln_class": "lfi", "url": "u2", "poc": "p"})
    sd.confirm({"vuln_class": "lfi", "severity": "high", "poc": "p", "evidence": "e"})
    assert len(sd.state["confirmed"]) == 1


def test_rollup_aggregates_confirmed(tmp_path):
    a = Apex(tmp_path / "t")
    sd = a.subdomain("box.t.com")
    sd.confirm({"vuln_class": "lfi", "severity": "high", "poc": "p"})
    sd.save()
    a.rollup()
    assert len(a.state["confirmed"]) == 1
    assert a.state["confirmed"][0]["host"] == "box.t.com"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_blackboard.py -v`
Expected: FAIL `ModuleNotFoundError`

- [ ] **Step 3: Write `blackboard.py`**

Create `amaterasu/agent/blackboard.py`:
```python
"""Two-level file blackboard: Apex (whole target) + Subdomain (per host)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _save_atomic(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(path)


class Subdomain:
    def __init__(self, apex_dir: Path, host: str):
        self.dir = apex_dir / host
        self.path = self.dir / "state.json"
        if self.path.exists():
            self.state = json.loads(self.path.read_text())
        else:
            self.state = {"host": host, "phase": "init", "surface": [],
                          "tested": [], "candidates": [], "confirmed": []}
            self.save()

    def save(self) -> None:
        _save_atomic(self.path, self.state)

    def add_surface(self, items: list[dict]) -> None:
        seen = {(s["url"], s.get("param", ""), s.get("vuln_class", ""))
                for s in self.state["surface"]}
        for it in items:
            key = (it["url"], it.get("param", ""), it.get("vuln_class", ""))
            if key not in seen:
                seen.add(key)
                self.state["surface"].append(it)
        self.save()

    def mark_tested(self, key: str) -> None:
        if key not in self.state["tested"]:
            self.state["tested"].append(key)
            self.save()

    def is_tested(self, key: str) -> bool:
        return key in self.state["tested"]

    def add_candidate(self, cand: dict) -> None:
        self.state["candidates"].append(cand)
        self.save()

    def confirm(self, finding: dict) -> None:
        self.state["confirmed"].append(finding)
        self.save()


class Apex:
    def __init__(self, target_dir: Path):
        self.dir = Path(target_dir)
        self.path = self.dir / "state.json"
        if self.path.exists():
            self.state = json.loads(self.path.read_text())
        else:
            self.state = {"name": self.dir.name, "phase": "init", "created": _now(),
                          "scope": {"in": [], "out": []},
                          "subdomains": [], "intel": [], "confirmed": []}
            self.save()

    def save(self) -> None:
        _save_atomic(self.path, self.state)

    def set_phase(self, phase: str) -> None:
        self.state["phase"] = phase
        self.save()

    def add_subdomain(self, host: str, live: bool, tech: list[str]) -> None:
        if any(s["host"] == host for s in self.state["subdomains"]):
            return
        self.state["subdomains"].append(
            {"host": host, "live": live, "tech": tech, "status": "new"})
        self.save()

    def add_intel(self, item: dict) -> None:
        key = (item.get("target"), item.get("cve"), item.get("skill"))
        if key not in {(i.get("target"), i.get("cve"), i.get("skill"))
                       for i in self.state["intel"]}:
            self.state["intel"].append(item)
            self.save()

    def subdomain(self, host: str) -> Subdomain:
        return Subdomain(self.dir, host)

    def rollup(self) -> None:
        """Aggregate confirmed findings from every subdomain folder into the apex."""
        rolled = []
        for sub in self.state["subdomains"]:
            sd = self.subdomain(sub["host"])
            for f in sd.state["confirmed"]:
                rolled.append({**f, "host": sub["host"]})
        # also pick up confirmed in subfolders not yet in subdomains[] (created ad hoc)
        for child in self.dir.iterdir() if self.dir.exists() else []:
            sp = child / "state.json"
            if child.is_dir() and sp.exists():
                st = json.loads(sp.read_text())
                for f in st.get("confirmed", []):
                    if not any(r["host"] == st.get("host") and r.get("poc") == f.get("poc")
                               for r in rolled):
                        rolled.append({**f, "host": st.get("host")})
        self.state["confirmed"] = rolled
        self.save()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_blackboard.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/blackboard.py amaterasu/agent/tests/test_blackboard.py
git commit -m "feat(agent): two-level file blackboard (apex + subdomain)"
```

---

### Task 3: Agent dispatch (ROE + provider + extract_json)

**Files:**
- Create: `amaterasu/agent/dispatch.py`
- Test: `amaterasu/agent/tests/test_dispatch.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/agent/tests/test_dispatch.py`:
```python
from amaterasu.agent.dispatch import build_roe, extract_json, run_agent
from amaterasu.agent.provider import FakeProvider


def test_extract_json_prefers_last_fenced():
    assert extract_json('```json\n[{"a":1}]\n``` end') == [{"a": 1}]
    assert extract_json('text {"x": "y"} more') == {"x": "y"}
    assert extract_json("no json here") is None
    assert extract_json('first {"a":1} then ```json\n{"b":2}\n```') == {"b": 2}


def test_build_roe_lists_scope():
    roe = build_roe(["*.t.com", "api.t.com"])
    assert "*.t.com" in roe and "api.t.com" in roe
    assert "json" in roe.lower()                  # tells the agent to emit json


def test_run_agent_prepends_roe_and_parses(monkeypatch):
    p = FakeProvider(['done ```json\n[{"vuln_class":"lfi","poc":"x"}]\n```'])
    out = run_agent("hunt", "body of the task", ["*.t.com"], provider=p)
    assert out["data"] == [{"vuln_class": "lfi", "poc": "x"}]
    # ROE + body were sent to the provider
    assert "RULES OF ENGAGEMENT" in p.calls[0]
    assert "body of the task" in p.calls[0]


def test_run_agent_handles_no_json():
    p = FakeProvider(["the agent rambled with no json block"])
    out = run_agent("hunt", "task", ["*.t.com"], provider=p)
    assert out["data"] is None                    # soft failure, no crash
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_dispatch.py -v`
Expected: FAIL `ModuleNotFoundError`

- [ ] **Step 3: Write `dispatch.py`**

Create `amaterasu/agent/dispatch.py`:
```python
"""Dispatch a specialized agent through the LLM provider; parse its JSON reply."""
from __future__ import annotations

import json
import re

from amaterasu.agent.config import DEFAULT_MODEL, HUNT_TIMEOUT

_ROE = (
    "RULES OF ENGAGEMENT:\n"
    "- SCOPE: ONLY these hosts are in scope: {hosts}. NEVER send a request to any "
    "other host. Out-of-scope traffic invalidates the finding.\n"
    "- NO destructive actions: no writes/updates/deletes, no spam, no account "
    "creation, no DoS. If proof would require an out-of-scope or intrusive action, "
    "report the finding and set proof_note and DO NOT perform it.\n"
    "- End your reply with a single fenced ```json``` block containing your "
    "structured result.\n"
)


def build_roe(in_scope: list[str]) -> str:
    return _ROE.format(hosts=", ".join(in_scope))


def extract_json(text: str):
    """Pull the last valid JSON array/object out of an agent reply."""
    if not text:
        return None
    blocks = re.findall(r"```json\s*(.*?)```", text, re.S)
    blocks += re.findall(r"```\s*(\[.*?\]|\{.*?\})\s*```", text, re.S)
    for b in reversed(blocks):
        try:
            return json.loads(b.strip())
        except Exception:
            pass
    for b in reversed(re.findall(r"(\[.*\]|\{.*\})", text, re.S)):
        try:
            return json.loads(b)
        except Exception:
            pass
    return None


def run_agent(role: str, body: str, in_scope: list[str], *, provider,
              model: str = DEFAULT_MODEL, max_turns: int = 40,
              timeout: int = HUNT_TIMEOUT) -> dict:
    prompt = build_roe(in_scope) + "\n# ROLE: " + role + "\n" + body
    text = provider.complete(prompt, model=model, max_turns=max_turns,
                             timeout=timeout, tools_on=False)
    return {"role": role, "raw": text, "data": extract_json(text)}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_dispatch.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/dispatch.py amaterasu/agent/tests/test_dispatch.py
git commit -m "feat(agent): agent dispatch with ROE prompt + JSON extraction"
```

---

### Task 4: Scope gate + scope-audit + rank

**Files:**
- Create: `amaterasu/agent/scope_gate.py`
- Create: `amaterasu/agent/rank.py`
- Test: `amaterasu/agent/tests/test_scope_rank.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/agent/tests/test_scope_rank.py`:
```python
from amaterasu.agent.scope_gate import ScopeGate, scope_audit
from amaterasu.agent.rank import rank_surface


def test_scope_gate_allows_in_blocks_out():
    g = ScopeGate(["*.t.com", "api.t.com"], ["blog.t.com"])
    assert g.allows("https://api.t.com/x") is True
    assert g.allows("https://sub.t.com/x") is True
    assert g.allows("https://blog.t.com/x") is False     # excluded
    assert g.allows("https://evil.com/x") is False


def test_scope_audit_flags_out_of_scope_hosts_in_poc():
    g = ScopeGate(["*.t.com"], [])
    poc = "curl https://api.t.com/a && curl https://evil.com/collect"
    bad = scope_audit(poc, g)
    assert "evil.com" in bad
    assert "api.t.com" not in bad


def test_rank_surface_impact_first():
    surface = [
        {"url": "a", "vuln_class": "open-redirect", "impact_tier": 3},
        {"url": "b", "vuln_class": "rce", "impact_tier": 0},
        {"url": "c", "vuln_class": "idor", "impact_tier": 2},
    ]
    ranked = rank_surface(surface)
    assert [s["url"] for s in ranked] == ["b", "c", "a"]   # tier 0,2,3
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_scope_rank.py -v`
Expected: FAIL `ModuleNotFoundError`

- [ ] **Step 3: Write `scope_gate.py` and `rank.py`**

Create `amaterasu/agent/scope_gate.py`:
```python
"""Scope gate (reuses cbb ScopeChecker) + deterministic post-PoC scope audit."""
from __future__ import annotations

import importlib.util
import re
from urllib.parse import urlparse

from amaterasu.agent.config import SCOPE_CHECKER


def _load_scope_checker_cls():
    spec = importlib.util.spec_from_file_location("cbb_scope_checker", SCOPE_CHECKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.ScopeChecker


class ScopeGate:
    def __init__(self, in_patterns: list[str], out_patterns: list[str] | None = None):
        self.in_patterns = in_patterns
        self._checker = _load_scope_checker_cls()(in_patterns, out_patterns or [])

    def allows(self, host_or_url: str) -> bool:
        return self._checker.is_in_scope(host_or_url)


_HOST_RE = re.compile(r"https?://([^/\s\"')]+)")


def scope_audit(text: str, gate: ScopeGate) -> list[str]:
    """Return the out-of-scope hostnames a PoC text touched (defense in depth)."""
    bad = []
    for m in _HOST_RE.findall(text or ""):
        host = urlparse("https://" + m if "://" not in m else m).hostname or m
        if not gate.allows("https://" + host) and host not in bad:
            bad.append(host)
    return bad
```

Create `amaterasu/agent/rank.py`:
```python
"""Impact-first ordering of a subdomain's attack surface."""
from __future__ import annotations


def rank_surface(surface: list[dict]) -> list[dict]:
    # lower impact_tier = higher impact = first; stable within a tier
    return sorted(surface, key=lambda s: s.get("impact_tier", 3))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_scope_rank.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/scope_gate.py amaterasu/agent/rank.py amaterasu/agent/tests/test_scope_rank.py
git commit -m "feat(agent): scope gate + post-PoC scope audit + impact-first rank"
```

---

### Task 5: Analyst (RAG, code) + recon (A3 runner wiring)

**Files:**
- Create: `amaterasu/agent/analyst.py`
- Create: `amaterasu/agent/recon.py`
- Test: `amaterasu/agent/tests/test_analyst_recon.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/agent/tests/test_analyst_recon.py`:
```python
from amaterasu.agent.analyst import analyze
from amaterasu.agent.recon import discover
from amaterasu.agent.scope_gate import ScopeGate


class _Hit:
    def __init__(self, ref, source, tier, vc, snip):
        self.ref, self.source, self.impact_tier = ref, source, tier
        self.vuln_class, self.snippet, self.title = vc, snip, ref


def test_analyze_turns_hits_into_intel():
    def fake_query(text):
        return [_Hit("CVE-2021-43798", "watchstack", 0, ["lfi"], "Grafana path traversal"),
                _Hit("lfi-path-traversal", "arsenal", 2, ["lfi"], "hunt LFI skill")]
    intel = analyze("Grafana 8.3.0 lfi", query_fn=fake_query)
    assert len(intel) == 2
    assert intel[0]["ref"] == "CVE-2021-43798"
    assert intel[0]["source"] == "watchstack"
    assert intel[0]["impact_tier"] == 0
    assert "lfi" in intel[0]["vuln_class"]


def test_discover_scope_filters_subdomains():
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        assert tool == "subfinder"
        return _Res("api.t.com\nblog.t.com\nevil.com\n")
    g = ScopeGate(["*.t.com"], ["blog.t.com"])
    subs = discover("t.com", g, runner_fn=fake_runner)
    assert "api.t.com" in subs
    assert "blog.t.com" not in subs        # excluded
    assert "evil.com" not in subs          # out of scope
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_analyst_recon.py -v`
Expected: FAIL `ModuleNotFoundError`

- [ ] **Step 3: Write `analyst.py` and `recon.py`**

Create `amaterasu/agent/analyst.py`:
```python
"""Deterministic RAG step: turn a tech/vuln query into blackboard intel (no LLM)."""
from __future__ import annotations


def analyze(query_text: str, *, query_fn, k: int = 5) -> list[dict]:
    """query_fn(text) -> list[Hit-like]. Returns intel dicts for the blackboard."""
    intel = []
    for h in query_fn(query_text)[:k]:
        intel.append({
            "target": query_text,
            "ref": getattr(h, "ref", ""),
            "source": getattr(h, "source", ""),
            "impact_tier": getattr(h, "impact_tier", 3),
            "vuln_class": getattr(h, "vuln_class", []),
            "note": (getattr(h, "snippet", "") or "")[:200],
        })
    return intel
```

Create `amaterasu/agent/recon.py`:
```python
"""Recon: A3-runner subdomain discovery, scope-filtered. (JS-mining is an A4b hook.)"""
from __future__ import annotations


def discover(apex_host: str, gate, *, runner_fn) -> list[str]:
    """runner_fn(tool, target) -> object with .stdout. Returns in-scope subdomains."""
    res = runner_fn("subfinder", apex_host)
    out = []
    for line in (getattr(res, "stdout", "") or "").splitlines():
        host = line.strip()
        if host and gate.allows("https://" + host) and host not in out:
            out.append(host)
    return out
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_analyst_recon.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/analyst.py amaterasu/agent/recon.py amaterasu/agent/tests/test_analyst_recon.py
git commit -m "feat(agent): deterministic RAG analyst + scope-filtered recon"
```

---

### Task 6: Orchestrator phase machine + CLI + mock end-to-end

**Files:**
- Create: `amaterasu/agent/orchestrator.py`
- Test: `amaterasu/agent/tests/test_orchestrator.py`

- [ ] **Step 1: Write the failing test (end-to-end `--mock`)**

Create `amaterasu/agent/tests/test_orchestrator.py`:
```python
import json

from amaterasu.agent.orchestrator import run
from amaterasu.agent.provider import FakeProvider


class _Res:
    def __init__(self, out): self.stdout = out


class _Hit:
    def __init__(self, ref, source, tier, vc):
        self.ref, self.source, self.impact_tier, self.vuln_class = ref, source, tier, vc
        self.snippet, self.title = "note", ref


def test_run_mock_end_to_end(tmp_path):
    # recon finds one in-scope subdomain with one surface item; hunt returns a
    # candidate; validate confirms it; report runs. All offline via fakes.
    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\nevil.com\n")          # evil.com filtered by scope
        return _Res("")

    def query_fn(text):
        return [_Hit("CVE-1", "watchstack", 0, ["lfi"])]

    provider = FakeProvider([
        # hunt -> one candidate
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl https://api.t.com/x"}]\n```',
        # validate -> confirm
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        # report
        '```json\n{"summary":"1 confirmed"}\n```',
    ])

    # one surface item is seeded so hunt has something to chew on
    seed_surface = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[],
               base=tmp_path, provider=provider, runner_fn=runner_fn,
               query_fn=query_fn, seed_surface=seed_surface, max_hunts=4)

    # blackboard evolved through to report
    assert apex.state["phase"] == "report"
    # evil.com was scope-filtered; api.t.com is a subdomain
    hosts = [s["host"] for s in apex.state["subdomains"]]
    assert "api.t.com" in hosts and "evil.com" not in hosts
    # intel was written by the deterministic analyst
    assert any(i["ref"] == "CVE-1" for i in apex.state["intel"])
    # the confirmed finding rolled up to the apex
    assert len(apex.state["confirmed"]) == 1
    assert apex.state["confirmed"][0]["host"] == "api.t.com"
    # report.md exists
    assert (tmp_path / "t.com" / "report.md").exists()


def test_run_mock_blocks_out_of_scope_poc(tmp_path):
    # hunt returns a candidate whose PoC touches an out-of-scope host -> NOT confirmed
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([
        '```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/x","poc":"curl https://evil.com/x"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://evil.com/x"}\n```',
        '```json\n{"summary":"x"}\n```',
    ])
    seed = [{"url": "https://api.t.com/x", "param": "u", "vuln_class": "ssrf", "impact_tier": 1}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=4)
    # PoC touched evil.com -> scope audit blocks promotion to confirmed
    assert len(apex.state["confirmed"]) == 0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -v`
Expected: FAIL `ModuleNotFoundError`

- [ ] **Step 3: Write `orchestrator.py`**

Create `amaterasu/agent/orchestrator.py`:
```python
"""The impact-first phase machine + CLI. All external deps are injectable."""
from __future__ import annotations

import argparse
from pathlib import Path

from amaterasu.agent import analyst as analyst_mod
from amaterasu.agent import recon as recon_mod
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.config import DEFAULT_MODEL, MAX_HUNTS, TARGETS_DIR
from amaterasu.agent.dispatch import run_agent
from amaterasu.agent.rank import rank_surface
from amaterasu.agent.scope_gate import ScopeGate, scope_audit


def _hunt_body(item: dict, intel: list[dict]) -> str:
    return (f"Hunt {item.get('vuln_class')} at {item.get('url')} "
            f"(param={item.get('param')}). Intel: {intel}. "
            "Return a JSON array of candidate findings, each with "
            "vuln_class, url, poc, proof_note.")


def _validate_body(cand: dict) -> str:
    return (f"Validate this candidate against the 7-Question Gate: {cand}. "
            "Re-test flaky signals. Return JSON "
            '{"confirmed": bool, "severity": str, "poc": str}.')


def _url_host(url: str) -> str:
    parts = url.split("/")
    return parts[2] if len(parts) > 2 else ""


def run(apex_host: str, *, in_scope: list[str], out_scope: list[str] | None = None,
        base: Path = TARGETS_DIR, provider, runner_fn, query_fn,
        seed_surface: list[dict] | None = None, model: str = DEFAULT_MODEL,
        max_hunts: int = MAX_HUNTS) -> Apex:
    gate = ScopeGate(in_scope, out_scope or [])
    apex = Apex(Path(base) / apex_host)
    apex.state["scope"] = {"in": in_scope, "out": out_scope or []}
    apex.set_phase("recon")

    # recon: discover in-scope subdomains
    for host in recon_mod.discover(apex_host, gate, runner_fn=runner_fn):
        apex.add_subdomain(host, live=True, tech=[])

    hunts = 0
    for sub in apex.state["subdomains"]:
        sd = apex.subdomain(sub["host"])
        if seed_surface:
            sd.add_surface([s for s in seed_surface
                            if (s.get("host") or _url_host(s["url"])) == sub["host"]])
        apex.set_phase("rank")
        for item in rank_surface(sd.state["surface"]):
            key = f"{item['url']}|{item.get('param','')}|{item.get('vuln_class','')}"
            if sd.is_tested(key) or hunts >= max_hunts:
                continue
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
        sd.save()

    apex.rollup()
    apex.set_phase("report")
    rres = run_agent("report", f"Write a report for: {apex.state['confirmed']}", in_scope,
                     provider=provider, model=model)
    (apex.dir / "report.md").write_text(
        (rres["raw"] or "# amaterasu report\n\nNo confirmed findings.\n"), encoding="utf-8")
    apex.save()
    return apex


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="amaterasu.agent.orchestrator",
                                description="amaterasu impact-first hunt orchestrator.")
    p.add_argument("apex")
    p.add_argument("--scope", required=True, help="program dir / file with in-scope patterns")
    p.add_argument("--max-hunts", type=int, default=MAX_HUNTS)
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--mock", action="store_true")
    args = p.parse_args(argv)

    in_scope = _read_scope(args.scope)
    if args.mock:
        from amaterasu.agent.provider import FakeProvider
        provider, runner_fn, query_fn = FakeProvider([]), (lambda t, x: _Empty()), (lambda t: [])
    else:
        from amaterasu.agent.provider import ClaudeCodeProvider
        from amaterasu.arsenal.runner import run_tool
        from amaterasu.rag.embed import Embedder
        from amaterasu.rag.query import query as rag_query
        from amaterasu.rag.store import Store
        provider = ClaudeCodeProvider()
        emb, store = Embedder(), Store()
        runner_fn = lambda tool, target: run_tool(tool, target, scope_file=args.scope)
        query_fn = lambda text: rag_query(text, embedder=emb, store=store)

    apex = run(args.apex, in_scope=in_scope, base=TARGETS_DIR, provider=provider,
               runner_fn=runner_fn, query_fn=query_fn, max_hunts=args.max_hunts,
               model=args.model)
    print(f"phase={apex.state['phase']} confirmed={len(apex.state['confirmed'])} "
          f"-> {apex.dir}")
    return 0


class _Empty:
    stdout = ""


def _read_scope(scope) -> list[str]:
    p = Path(scope)
    if p.is_dir():
        p = p / "program.txt"
    if not p.exists():
        return []
    return [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


if __name__ == "__main__":
    import sys
    sys.exit(main())
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Verify CLI parses without external deps**

Run: `python3 -m amaterasu.agent.orchestrator --help`
Expected: usage listing `apex`, `--scope`, `--max-hunts`, `--mock` (no import/Docker errors)

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator.py
git commit -m "feat(agent): impact-first phase machine + CLI + mock end-to-end"
```

---

### Task 7: Role prompts + README + full suite

**Files:**
- Create: `amaterasu/agent/roles/hunt.md`, `validate.md`, `report.md`, `recon.md`
- Create: `amaterasu/agent/AGENT.md`
- Test: full suite

- [ ] **Step 1: Run the full agent suite**

Run: `python3 -m pytest amaterasu/agent/tests/ -q`
Expected: PASS (~19 tests across provider/blackboard/dispatch/scope_rank/analyst_recon/orchestrator).

- [ ] **Step 2: Write the role prompt files**

Create `amaterasu/agent/roles/hunt.md`:
```markdown
# Hunt agent

You are a focused bug-bounty hunter. You are given ONE surface item, the relevant
intel (CVEs, the matching hunt skill, the tool to use), and the rules of
engagement. Confirm whether the vuln is exploitable RIGHT NOW.

- Use the named skill + tool; do not spray unrelated payloads.
- Stay strictly in scope. Read-only proof only.
- End with a fenced ```json``` array of candidates:
  `[{"vuln_class": "...", "url": "...", "poc": "...", "proof_note": "..."}]`
```

Create `amaterasu/agent/roles/validate.md`:
```markdown
# Validate agent

You receive ONE candidate finding. Apply the 7-Question Gate. Re-test flaky
signals (e.g. a time-based SQLi twice to rule out network jitter). Kill
false positives.

- End with a fenced ```json``` object:
  `{"confirmed": true|false, "severity": "...", "poc": "..."}`
```

Create `amaterasu/agent/roles/report.md`:
```markdown
# Report agent

You receive the list of CONFIRMED findings. Write a clean, submission-ready
report (per-finding: title, severity, impact, steps to reproduce, PoC, fix).
Human tone, no AI slop. Only confirmed, demonstrable findings.
```

Create `amaterasu/agent/roles/recon.md`:
```markdown
# Recon agent

You analyze recon output and the discovered tech stack. When you see a 403/401,
suggest the bypass tool; when you see a versioned product, flag it for the RAG
analyst. Produce a prioritized, scope-filtered surface.

- End with a fenced ```json``` array of surface items:
  `[{"url": "...", "param": "...", "vuln_class": "...", "impact_tier": 0-3}]`
```

- [ ] **Step 3: Write `AGENT.md`**

Create `amaterasu/agent/AGENT.md`:
```markdown
# amaterasu Agent Orchestrator (A4a)

The impact-first hunt spine. A deterministic phase machine drives specialized
agents that communicate through a two-level file blackboard.

## Run

    python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir>
    python3 -m amaterasu.agent.orchestrator <apex> --scope <dir> --mock      # offline dry-run

Phases: scope → recon → rank → analyst → hunt → validate → report.

- **Deterministic (code):** scope gate, recon (A3 runner), rank (impact-first),
  analyst (C `query` → intel, zero LLM tokens), scope-audit, blackboard.
- **LLM (claude -p via the provider):** hunt, validate, report.

## Blackboard

    targets/<apex>/state.json           # scope, subdomains, intel, confirmed roll-up
    targets/<apex>/<subdomain>/state.json   # surface, tested, candidates, confirmed
    targets/<apex>/report.md

Atomic saves → Ctrl-C safe + resumable.

## Safety

Three layers: pre-dispatch scope gate (no agent at an out-of-scope host) + ROE in
every prompt + deterministic post-PoC scope audit (a PoC touching an out-of-scope
host is NOT promoted to confirmed). Aggressive tools stay `--confirm`-gated by A3.

## LLM decoupling

`provider.py` defines `LLMProvider`; `ClaudeCodeProvider` is the default. Swapping
to a local LLM / DeepSeek / OpenAI is a new provider class — zero orchestrator
changes.

Out of scope here (A4b): MCP Burp/Caido/HackerOne, browser-use, Claude Code
plugin packaging, fine prompt-tuning.
```

- [ ] **Step 4: Commit**

```bash
git add amaterasu/agent/roles amaterasu/agent/AGENT.md
git commit -m "docs(agent): role prompts + AGENT.md"
```

---

## Final note for the executor

After all tasks: dispatch a final whole-implementation review (focus: the scope
gate + scope-audit cannot be bypassed in the orchestrator loop, the `--mock` flow
makes zero external calls, the provider abstraction is clean, dedup/resume work,
and the impact-first ordering holds). Then use
superpowers:finishing-a-development-branch. `targets/` is gitignored; the agent
package + roles + AGENT.md are committed.
