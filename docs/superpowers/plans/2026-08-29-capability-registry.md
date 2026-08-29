# Capability Registry + MCP Layer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `agent/capabilities.py` — a single registry exposing amaterasu's
arsenal tools, skills, hunt personas, and full pipeline as uniform
`Capability` objects any caller can list and invoke — then expose it over a
new MCP server, `capabilities`.

**Architecture:** Four independent loader functions (arsenal tools, skills,
personas, the one-entry pipeline) each build `Capability` records from an
existing on-disk source, unchanged. `list_capabilities()` concatenates all
four (cached per process). `invoke_capability()` dispatches by `kind` to the
matching backend — `arsenal.runner.run_tool`, `agent.personas.load_skill`,
`agent.dispatch.run_agent`, or a subprocess CLI call — doing only the
minimal adaptation each backend's real signature requires (e.g. writing
`in_scope` to a temp scope file for the two backends that expect a
`scope_file` path instead of a list). No safety logic is added or
duplicated; every backend's existing fail-closed check runs unchanged.

**Tech Stack:** Python 3, pytest, PyYAML (already a dependency —
`arsenal/registry.py` and `rag/ingest.py` both use it). Run pytest from
INSIDE the repo (`conftest.py` roots imports; no PYTHONPATH).

**Spec:** `docs/superpowers/specs/2026-08-29-capability-registry-design.md`

## Global Constraints

- Package rooting: imports `amaterasu.<sub>`; `python3 -m pytest agent/tests`
  runs from INSIDE this repo (`conftest.py` roots imports on the parent, no
  PYTHONPATH prefix).
- `feedback_generic_over_juiceshop`: everything here is generic — no
  Juice-Shop / eval-challenge coupling anywhere in `agent/capabilities.py`.
- Never delete or weaken an existing test.
- The registry NEVER makes a scope decision itself — `invoke_capability`
  requires `in_scope: list[str]` as a mandatory keyword arg (no default), and
  every backend it calls keeps its own existing fail-closed check
  (`arsenal.runner.run_tool`'s `scope_check`, the CLI's own `ScopeGate`).
  `dispatch.run_agent` takes `in_scope` natively; `arsenal.runner.run_tool`
  and the pipeline CLI take a `scope_file`/`--scope` **path** instead — the
  registry adapts by writing `in_scope` to a temp file, once, in one shared
  helper (Task 5), not duplicated per loader.
- Reuse existing parsers — do not write a new YAML-frontmatter parser.
  `rag.ingest.parse_md(text) -> tuple[dict, str]` already splits frontmatter
  from body; `agent.personas.load_skill(name)` already returns a skill's
  body with frontmatter stripped. Both get reused, not reimplemented.
- `arsenal/manifest.yaml` is NOT the tool registry (a spec correction made
  2026-08-29, after reading the actual files) — it is a curation audit trail
  already materialized into `skills/`. The real runnable-tool registry is
  `arsenal/tools.yaml`, loaded via `arsenal.registry.load_registry()`.

---

### Task 1: `Capability` dataclass + `_load_arsenal_capabilities`

**Files:**
- Create: `agent/capabilities.py`
- Test: `agent/tests/test_capabilities.py` (new)

**Interfaces:**
- Consumes: `arsenal.registry.load_registry() -> list[dict]` (each dict has
  `name, category, safety, requires_confirmation, when_to_use, ...` — see
  `arsenal/tools.yaml`).
- Produces: `Capability` dataclass (`id: str, kind: str, category: str,
  vuln_class: str | None, description: str, required_args: list[str]`) and
  `_load_arsenal_capabilities() -> list[Capability]`, the first of four
  loaders `list_capabilities` (Task 5) will concatenate.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_capabilities.py
from amaterasu.agent.capabilities import Capability, _load_arsenal_capabilities

def test_load_arsenal_capabilities_matches_tools_yaml_count():
    from amaterasu.arsenal.registry import load_registry
    real_tools = load_registry()
    caps = _load_arsenal_capabilities()
    assert len(caps) == len(real_tools)
    assert all(isinstance(c, Capability) for c in caps)
    assert all(c.kind == "arsenal_tool" for c in caps)

def test_load_arsenal_capabilities_shape_for_a_known_tool():
    caps = {c.id: c for c in _load_arsenal_capabilities()}
    httpx = caps["httpx"]
    assert httpx.category == "probe"
    assert httpx.description == "On a subdomain/URL list from recon, to find which hosts are live HTTP(S) and grab title, tech stack, and status code in one pass."
    assert httpx.required_args == ["target"]

def test_load_arsenal_capabilities_exploit_tool_requires_confirm_arg():
    caps = {c.id: c for c in _load_arsenal_capabilities()}
    sqlmap = caps["sqlmap"]
    assert "confirm" in sqlmap.required_args
```

Before finalizing this test, run `python3 -c "import yaml; d=yaml.safe_load(open('arsenal/tools.yaml')); print([t['name'] for t in d['tools'] if t['name'] in ('httpx','sqlmap')])"` to confirm both tool names exist and re-read their exact `when_to_use`/`category` values from `arsenal/tools.yaml` if the file has since changed — copy the real current string into the test, don't rely on the one quoted above if it drifted.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_capabilities.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.agent.capabilities'`.

- [ ] **Step 3: Write minimal implementation**

```python
# agent/capabilities.py
"""Single registry of everything amaterasu can do — arsenal tools, skills,
hunt personas, and the full pipeline — as uniform Capability objects any
caller (an interactive Claude Code session today, an autonomous agent loop
later) can list and invoke without knowing each backend's own shape."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Capability:
    id: str
    kind: str                    # "arsenal_tool" | "skill" | "persona" | "pipeline"
    category: str
    vuln_class: str | None
    description: str
    required_args: list[str]


def _load_arsenal_capabilities() -> list[Capability]:
    from amaterasu.arsenal.registry import load_registry
    caps = []
    for tool in load_registry():
        required = ["target"]
        if tool.get("requires_confirmation"):
            required.append("confirm")
        caps.append(Capability(
            id=tool["name"], kind="arsenal_tool", category=tool.get("category", ""),
            vuln_class=None, description=tool.get("when_to_use", ""),
            required_args=required))
    return caps
```

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_capabilities.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/capabilities.py agent/tests/test_capabilities.py
git commit -m "feat(agent): capability registry — arsenal tool loader

First of four Capability loaders (arsenal/skill/persona/pipeline). Reads
arsenal/tools.yaml via the existing arsenal.registry.load_registry() —
NOT arsenal/manifest.yaml, which is a curation audit trail already
materialized into skills/, not a runnable-tool registry.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: `_load_skill_capabilities`

**Files:**
- Modify: `agent/capabilities.py`
- Test: `agent/tests/test_capabilities.py`

**Interfaces:**
- Consumes: `rag.ingest.parse_md(text: str) -> tuple[dict, str]` (frontmatter
  dict, body) — reused, not reimplemented. Real `skills/*/SKILL.md`
  frontmatter fields (verified this session): `name, description,
  capability_id, doc_id, category, vuln_class`.
- Produces: `_load_skill_capabilities() -> list[Capability]`, `kind="skill"`.

- [ ] **Step 1: Write the failing test**

```python
def test_load_skill_capabilities_finds_account_takeover():
    from amaterasu.agent.capabilities import _load_skill_capabilities
    caps = {c.id: c for c in _load_skill_capabilities()}
    ato = caps["account-takeover"]
    assert ato.kind == "skill"
    assert ato.category == "auth"
    assert ato.vuln_class == "account-takeover"
    assert "9 distinct paths to ATO" in ato.description

def test_load_skill_capabilities_covers_every_skill_dir():
    from amaterasu.agent.capabilities import _load_skill_capabilities
    from pathlib import Path
    skill_dirs = [p for p in Path("skills").iterdir()
                 if p.is_dir() and (p / "SKILL.md").exists()]
    caps = _load_skill_capabilities()
    assert len(caps) == len(skill_dirs)
```

Run `head -8 skills/account-takeover/SKILL.md` first to confirm the exact
current frontmatter text before finalizing the description assertion (skill
docs are hand-edited and can drift).

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_capabilities.py -k skill_capabilities -v`
Expected: FAIL — function does not exist yet.

- [ ] **Step 3: Write minimal implementation**

Add to `agent/capabilities.py`:

```python
def _load_skill_capabilities() -> list[Capability]:
    from pathlib import Path
    from amaterasu.rag.ingest import parse_md
    caps = []
    for skill_dir in sorted(Path("skills").iterdir()):
        md = skill_dir / "SKILL.md"
        if not md.exists():
            continue
        fm, _body = parse_md(md.read_text(encoding="utf-8"))
        caps.append(Capability(
            id=fm.get("capability_id", skill_dir.name), kind="skill",
            category=fm.get("category", ""), vuln_class=fm.get("vuln_class"),
            description=fm.get("description", ""), required_args=[]))
    return caps
```

`required_args=[]` — invoking a skill (Task 5) only reads its content, it
never sends traffic to a target, so no `target`/`confirm` args apply.

**Note:** `Path("skills")` is relative to the process's working directory,
matching how `arsenal.registry.load_registry()` (Task 1) already resolves
`arsenal/tools.yaml` relative to the repo root the CLI/tests already run
from (per the Global Constraints package-rooting note) — no new path
convention introduced.

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_capabilities.py -v`
Expected: PASS (both new tests + Task 1's).

- [ ] **Step 5: Commit**

```bash
git add agent/capabilities.py agent/tests/test_capabilities.py
git commit -m "feat(agent): capability registry — skill loader

Reuses rag.ingest.parse_md (no new frontmatter parser) to read the
capability_id/category/vuln_class/description fields skills/*/SKILL.md
already carries. Skill capabilities have no required_args — invoking one
returns its content, it never sends traffic.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: `_load_persona_capabilities`

**Files:**
- Modify: `agent/capabilities.py`
- Test: `agent/tests/test_capabilities.py`

**Interfaces:**
- Consumes: `agent/roles/*.md` (12 files on disk: `auth_hunt, cve-analyst,
  explore, hunt, recon, recon_strategist, report, senior, strategist,
  triage, triage_batch, validate`; frontmatter is inconsistent across
  them — some have `name:`/`role:`, some don't).
- Produces: `_load_persona_capabilities() -> list[Capability]`,
  `kind="persona"`, `id` = filename stem (not frontmatter — see Note below).

- [ ] **Step 1: Write the failing test**

```python
def test_load_persona_capabilities_covers_every_role_file():
    from amaterasu.agent.capabilities import _load_persona_capabilities
    from pathlib import Path
    role_files = list(Path("agent/roles").glob("*.md"))
    caps = _load_persona_capabilities()
    assert len(caps) == len(role_files)
    assert all(c.kind == "persona" for c in caps)

def test_load_persona_capabilities_hunt_persona_present():
    from amaterasu.agent.capabilities import _load_persona_capabilities
    ids = {c.id for c in _load_persona_capabilities()}
    assert "hunt" in ids
    assert "auth_hunt" in ids
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_capabilities.py -k persona_capabilities -v`
Expected: FAIL — function does not exist yet.

- [ ] **Step 3: Write minimal implementation**

Add to `agent/capabilities.py`:

```python
def _load_persona_capabilities() -> list[Capability]:
    from pathlib import Path
    caps = []
    for role_file in sorted(Path("agent/roles").glob("*.md")):
        caps.append(Capability(
            id=role_file.stem, kind="persona", category="hunt",
            vuln_class=None, description=f"amaterasu hunt persona: {role_file.stem}",
            required_args=["target", "in_scope"]))
    return caps
```

**Note on `id`:** frontmatter across `agent/roles/*.md` is inconsistent
(confirmed this session — `auth_hunt.md` has `name: auth_hunt` /
`role: Authenticated multi-account hunter`, `cve-analyst.md` has only
`role: cve-analyst`, no `name:`). Using the filename stem for `id` sidesteps
that inconsistency entirely rather than requiring a repo-wide frontmatter
normalization as a prerequisite for this task — a deliberate scope choice,
not an oversight.

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_capabilities.py -v`
Expected: PASS (all tests so far).

- [ ] **Step 5: Commit**

```bash
git add agent/capabilities.py agent/tests/test_capabilities.py
git commit -m "feat(agent): capability registry — persona loader

id is the agent/roles/*.md filename stem, not frontmatter — role-file
frontmatter is inconsistent across the 12 files (some have name:/role:,
some don't) and normalizing it repo-wide is out of scope here.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: `_load_pipeline_capability`

**Files:**
- Modify: `agent/capabilities.py`
- Test: `agent/tests/test_capabilities.py`

**Interfaces:**
- Produces: `_load_pipeline_capability() -> list[Capability]` — exactly one
  entry, `id="full_hunt"`, `kind="pipeline"`.

- [ ] **Step 1: Write the failing test**

```python
def test_load_pipeline_capability_is_a_single_full_hunt_entry():
    from amaterasu.agent.capabilities import _load_pipeline_capability
    caps = _load_pipeline_capability()
    assert len(caps) == 1
    assert caps[0].id == "full_hunt"
    assert caps[0].kind == "pipeline"
    assert caps[0].required_args == ["target", "in_scope"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_capabilities.py -k pipeline_capability -v`
Expected: FAIL — function does not exist yet.

- [ ] **Step 3: Write minimal implementation**

Add to `agent/capabilities.py`:

```python
def _load_pipeline_capability() -> list[Capability]:
    return [Capability(
        id="full_hunt", kind="pipeline", category="pipeline", vuln_class=None,
        description="Run the full amaterasu hunt pipeline (recon through "
                    "report) unchanged, via the existing orchestrator CLI.",
        required_args=["target", "in_scope"])]
```

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_capabilities.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/capabilities.py agent/tests/test_capabilities.py
git commit -m "feat(agent): capability registry — pipeline loader (full_hunt)

One entry wrapping the existing orchestrator CLI unchanged — no phase
extraction, no orchestrator.py change. This is the 'run everything' escape
hatch alongside the three granular loaders.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 5: `list_capabilities` + `invoke_capability` + the scope-file adapter

**Files:**
- Modify: `agent/capabilities.py`
- Test: `agent/tests/test_capabilities.py`

**Interfaces:**
- Consumes: all four loaders (Tasks 1-4); `amaterasu.arsenal.runner.run_tool`,
  `amaterasu.agent.personas.load_skill`, `amaterasu.agent.dispatch.run_agent`
  (all existing, unchanged signatures).
- Produces:
  `list_capabilities(*, kind: str | None = None, vuln_class: str | None = None) -> list[Capability]`
  and
  `invoke_capability(cap_id: str, *, target: str, in_scope: list[str], args: dict | None = None, provider=None) -> dict`.
  `invoke_capability` raises `ValueError` if `cap_id` is unknown, and (per
  the Global Constraint) `in_scope` has no default — omitting it is a
  `TypeError` from Python's own keyword-only enforcement, not custom code.

- [ ] **Step 1: Write the failing tests**

```python
def test_list_capabilities_concatenates_all_four_kinds():
    from amaterasu.agent.capabilities import list_capabilities
    kinds = {c.kind for c in list_capabilities()}
    assert kinds == {"arsenal_tool", "skill", "persona", "pipeline"}

def test_list_capabilities_filters_by_kind():
    from amaterasu.agent.capabilities import list_capabilities
    only_skills = list_capabilities(kind="skill")
    assert only_skills and all(c.kind == "skill" for c in only_skills)

def test_invoke_capability_unknown_id_raises():
    from amaterasu.agent.capabilities import invoke_capability
    import pytest
    with pytest.raises(ValueError):
        invoke_capability("not-a-real-capability", target="x", in_scope=["*.x.com"])

def test_invoke_capability_requires_in_scope_keyword():
    from amaterasu.agent.capabilities import invoke_capability
    import pytest
    with pytest.raises(TypeError):
        invoke_capability("httpx", target="x")   # in_scope omitted

def test_invoke_capability_arsenal_tool_routes_through_run_tool(monkeypatch, tmp_path):
    calls = []
    def fake_run_tool(tool_name, target, extra_args=(), scope_file=None, confirm=False, **kw):
        calls.append((tool_name, target, scope_file))
        class _Res:
            ok, output = True, "fake output"
        return _Res()
    monkeypatch.setattr("amaterasu.arsenal.runner.run_tool", fake_run_tool)
    from amaterasu.agent.capabilities import invoke_capability
    result = invoke_capability("httpx", target="api.t.com", in_scope=["*.t.com"])
    assert calls[0][0] == "httpx"
    assert calls[0][1] == "api.t.com"
    # scope_file must be a real path invoke_capability wrote in_scope into
    from pathlib import Path
    written = Path(calls[0][2]).read_text()
    assert "*.t.com" in written

def test_invoke_capability_skill_returns_content_no_target_call(monkeypatch):
    from amaterasu.agent.capabilities import invoke_capability
    result = invoke_capability("account-takeover", target="unused",
                               in_scope=["*.t.com"])
    assert "ATO" in result["content"] or "account takeover" in result["content"].lower()

def test_invoke_capability_persona_routes_through_run_agent(monkeypatch):
    calls = []
    def fake_run_agent(role, body, in_scope, *, provider, **kw):
        calls.append((role, in_scope, provider))
        return {"raw": "fake hunt result"}
    monkeypatch.setattr("amaterasu.agent.dispatch.run_agent", fake_run_agent)
    from amaterasu.agent.capabilities import invoke_capability
    result = invoke_capability("hunt", target="api.t.com", in_scope=["*.t.com"],
                               provider="fake-provider-sentinel")
    assert calls[0][0] == "hunt"
    assert calls[0][1] == ["*.t.com"]
    assert calls[0][2] == "fake-provider-sentinel"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_capabilities.py -k "list_capabilities or invoke_capability" -v`
Expected: FAIL — neither function exists yet.

- [ ] **Step 3: Write minimal implementation**

Add to `agent/capabilities.py`:

```python
def list_capabilities(*, kind: str | None = None,
                      vuln_class: str | None = None) -> list[Capability]:
    all_caps = (_load_arsenal_capabilities() + _load_skill_capabilities()
               + _load_persona_capabilities() + _load_pipeline_capability())
    if kind is not None:
        all_caps = [c for c in all_caps if c.kind == kind]
    if vuln_class is not None:
        all_caps = [c for c in all_caps if c.vuln_class == vuln_class]
    return all_caps


def _scope_file(in_scope: list[str]):
    import tempfile
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
    f.write("\n".join(in_scope) + "\n")
    f.close()
    return f.name


def invoke_capability(cap_id: str, *, target: str, in_scope: list[str],
                      args: dict | None = None, provider=None) -> dict:
    args = args or {}
    caps = {c.id: c for c in list_capabilities()}
    if cap_id not in caps:
        raise ValueError(f"unknown capability {cap_id!r}")
    cap = caps[cap_id]

    if cap.kind == "arsenal_tool":
        from amaterasu.arsenal.runner import run_tool
        res = run_tool(cap_id, target, scope_file=_scope_file(in_scope),
                       confirm=bool(args.get("confirm", False)))
        return {"ok": res.ok, "output": res.output}

    if cap.kind == "skill":
        from amaterasu.agent.personas import load_skill
        return {"content": load_skill(cap_id)}

    if cap.kind == "persona":
        from amaterasu.agent.dispatch import run_agent
        res = run_agent(cap_id, args.get("body", f"Hunt {target}."), in_scope,
                        provider=provider)
        return res

    if cap.kind == "pipeline":
        import subprocess
        with open(_scope_file(in_scope)) as f:
            pass  # scope_file needs to be a directory or program.txt-bearing
                  # path per orchestrator.py's --scope contract; write into a dir
        import tempfile
        scope_dir = tempfile.mkdtemp()
        from pathlib import Path
        (Path(scope_dir) / "program.txt").write_text("\n".join(in_scope) + "\n")
        cmd = ["python3", "-m", "amaterasu.agent.orchestrator", target,
              "--scope", scope_dir]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        return {"returncode": proc.returncode, "stdout": proc.stdout,
                "stderr": proc.stderr}

    raise ValueError(f"unhandled capability kind {cap.kind!r}")  # pragma: no cover
```

Clean up the stray `with open(...) as f: pass` line in the pipeline branch
above before committing — it was left from drafting and does nothing; the
`tempfile.mkdtemp()` + `program.txt` write below it is the real
implementation. Remove the dead `with open` block entirely.

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_capabilities.py -v`
Expected: PASS, all tests including Tasks 1-4's.

- [ ] **Step 5: Run the full agent suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS — this module is purely additive, nothing else imports it yet.

- [ ] **Step 6: Commit**

```bash
git add agent/capabilities.py agent/tests/test_capabilities.py
git commit -m "feat(agent): capability registry — list_capabilities + invoke_capability

Uniform dispatcher over the four loaders. in_scope (list[str]) is the one
caller-facing scope shape; the arsenal_tool and pipeline backends each need
a scope_file/--scope PATH instead, so invoke_capability writes a temp file
once per call rather than pushing that adaptation into every loader. No
new safety logic — run_tool's scope_check and the CLI's ScopeGate are
unchanged and un-bypassable; in_scope has no default (a TypeError, not a
permissive fallback, if a caller omits it).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 6: `agent/mcp/capabilities_mcp_server.py`

**Files:**
- Create: `agent/mcp/capabilities_mcp_server.py`
- Modify: `agent/mcp/amaterasu-mcp.json` (register the new server)
- Test: `agent/tests/test_capabilities_mcp_server.py` (new) — or alongside
  `test_capabilities.py` if this repo's existing MCP servers (check
  `agent/mcp/memory_mcp_server.py`'s test, if any, for the established
  pattern first)

**Interfaces:**
- Consumes: `agent.capabilities.list_capabilities`,
  `agent.capabilities.invoke_capability` (Task 5, unchanged).
- Produces: an MCP server exposing two tools, `list_capabilities` and
  `invoke_capability`, matching Task 5's functions' parameters one-for-one
  (the MCP layer is a thin JSON-in/JSON-out wrapper, no new logic).

- [ ] **Step 1: Read the existing pattern**

Open `agent/mcp/memory_mcp_server.py` (the smallest existing MCP server per
`ls agent/mcp/` — 1.8K) and copy its structure exactly: how it constructs
the `mcp` server object, how it registers a tool function, how it returns
JSON-serializable results. Do not invent a different MCP server shape.

- [ ] **Step 2: Write the server**

Following the pattern read in Step 1, create `agent/mcp/capabilities_mcp_server.py`
with two tools wrapping `agent.capabilities.list_capabilities` and
`agent.capabilities.invoke_capability` — parameters and return shapes
identical to Task 5's functions (dataclass `Capability` results serialized
via `dataclasses.asdict`).

- [ ] **Step 3: Write a smoke test**

Following whatever test pattern the existing MCP servers use (check for
`agent/tests/test_memory_mcp_server.py` or similar first — mirror it), add
a test that imports the new server module and confirms both tools are
registered and callable against the real `agent.capabilities` functions
(no need to re-test routing logic — Task 5 already covers that
exhaustively; this test only confirms the MCP wrapping itself works).

- [ ] **Step 4: Register in the MCP registry**

In `agent/mcp/amaterasu-mcp.json`, add an 8th entry alongside the existing
7 (`rag, hackerone, burp, arsenal, replay, memory, chrome`):

```json
    "capabilities": {
      "command": "python3",
      "args": ["-m", "amaterasu.agent.mcp.capabilities_mcp_server"]
    },
```

Match the existing `arsenal`/`memory`/`replay` entries' exact style (they
are the other pure-Python `-m` invocations in this file — copy their
formatting, not `burp`'s or `chrome`'s, which have different invocation
shapes for non-Python backends).

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/mcp/capabilities_mcp_server.py agent/mcp/amaterasu-mcp.json agent/tests/test_capabilities_mcp_server.py
git commit -m "feat(mcp): expose the capability registry as an MCP server

Thin wrapper over agent.capabilities.list_capabilities/invoke_capability —
no new logic, same routing/safety as the Task 5 functions. Registered as
the 8th MCP server (capabilities), alongside rag/hackerone/burp/arsenal/
replay/memory/chrome.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 7: Full-suite regression gate

**Files:** none (verification only).

- [ ] **Step 1: Full suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS, all green — no existing test touched `agent/capabilities.py`
or the new MCP server before this plan, so zero regressions are possible
outside what Tasks 1-6 already verified; this is the final confirmation.

- [ ] **Step 2: Confirm no unrelated strays were committed**

Run: `git log --oneline main..HEAD` (expect exactly 6 commits, Tasks 1-6)
and `git show --stat <sha>` for each (expect only
`agent/capabilities.py`, `agent/tests/test_capabilities.py`,
`agent/mcp/capabilities_mcp_server.py`, `agent/mcp/amaterasu-mcp.json`,
`agent/tests/test_capabilities_mcp_server.py` across all six).

- [ ] **Step 3: Hand off**

Capability registry complete. The autonomous agent-loop (Part B of the
Group D roadmap discussion) is a follow-up spec that consumes this
registry — it is not part of this plan.

---

## Self-Review

**Spec coverage:** both spec components covered — Component 1 (the
registry, all four loaders + dispatcher) is Tasks 1-5; Component 2 (the MCP
server) is Task 6, explicitly built after Component 1 per the spec's "Next
step". ✅

**Placeholder scan:** every loader's code is real, grounded in signatures
read from the actual files this session (`arsenal.registry.load_registry()`,
`rag.ingest.parse_md`, `agent.personas.load_skill`, `agent.dispatch.run_agent`,
`arsenal.runner.run_tool`, the CLI's `--scope` contract). Task 5's draft
implementation contains one intentionally-flagged dead line (the stray
`with open(...) as f: pass`) with an explicit instruction to delete it
before committing — not a silent placeholder, a called-out cleanup step. ✅

**Type consistency:** `Capability` fields are used identically by all four
loaders (Tasks 1-4) and by `list_capabilities`'s filters (Task 5).
`invoke_capability`'s `in_scope: list[str]` / `target: str` / `args: dict`
signature is fixed in Task 5 and consumed unchanged by Task 6's MCP
wrapper. ✅

**Ordering:** Tasks 1-4 are independent loaders (could run in any order);
Task 5 depends on all four existing; Task 6 depends on Task 5; Task 7 is
the final gate. Sequenced 1→7 for reviewer convenience, not because 1-4
have a real dependency on each other. ✅

## Execution Handoff

**Plan complete and saved to `docs/superpowers/plans/2026-08-29-capability-registry.md`. Two execution options:**

**1. Subagent-Driven (recommended)** — fresh subagent per task, two-stage review between tasks, fast iteration.

**2. Inline Execution** — batch execution in this session with checkpoints via executing-plans.

**Which approach?**
