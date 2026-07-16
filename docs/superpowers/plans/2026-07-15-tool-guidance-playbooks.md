# Tool-Guidance Playbooks + Push — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give every abuse tool in the hunt flow a per-tool playbook (mined from real KB/refs), push it into the hunt prompt keyed by suspected vuln class, and guarantee an injected playbook's class gets ≥1 dispatch — so XSS-abuse tools (dalfox/xsstrike/chrome) actually fire.

**Architecture:** Static per-tool playbook files under `agent/playbooks/`, loaded by a pure-code renderer added to `agent/tool_playbook.py`, injected via the single common hunt path `personas.build_context(role, vuln_class)` (covers generic + dedicated + auth_hunt), plus a deterministic retention floor in the per-host suspected-class slice so playbook classes aren't budget-starved.

**Tech Stack:** Python 3.10, pytest, PyYAML, existing amaterasu agent package. No new deps.

## Global Constraints

- Package-rooted imports: everything is `amaterasu.<sub>` (e.g. `amaterasu.agent.tool_playbook`). Tests run from INSIDE the repo (`python3 -m pytest agent/tests`); `conftest.py` roots imports.
- Deterministic code only for selection/rendering/budget — NO LLM, NO network in `tool_playbook.py` or the budget floor.
- Generic-first (`feedback_generic_over_juiceshop`): NO Juice-Shop/JS-specific logic in pipeline code. Playbook CONTENT is tool/vuln-class generic.
- Aggressive/DoS flags stay banned: playbook INVOKE sections must never instruct destructive flags. sqlmap stays enumeration-safe; the existing `_BANNED_FLAGS` guard remains authoritative.
- Fail-soft: a missing/corrupt playbook file → `""`, never raises (mirrors `_load_catalog`).
- In-scope tools (11): `dalfox, xsstrike, sqlmap, jwt_tool, byp4xx, arjun, ffuf, katana, linkfinder, nuclei, chrome`. `chrome` is NOT in `arsenal/tools.yaml` (it is the chrome-devtools MCP) — it is keyed by client-side vuln class, not by the CLI catalog intersection.

---

## File Structure

- Create: `agent/playbooks/<tool>.md` (11 files) — per-tool playbook, YAML frontmatter + fixed sections.
- Modify: `agent/tool_playbook.py` — add loader/renderer + extend `VULN_CLASS_TOOLS` + `playbook_classes()`.
- Modify: `agent/personas.py:build_context` — inject rendered playbooks for hunt/auth_hunt.
- Modify: `agent/orchestrator.py:~922` — retention floor in the suspected slice.
- Create: `agent/tests/test_tool_playbook_render.py` — loader/renderer + schema/reachability tests.
- Create: `agent/tests/test_playbook_injection.py` — build_context wiring test.
- Create: `agent/tests/test_playbook_budget_floor.py` — retention floor test.

---

## Task 1: Playbook loader/renderer + catalog + stub files

**Files:**
- Create: `agent/playbooks/{dalfox,xsstrike,sqlmap,jwt_tool,byp4xx,arjun,ffuf,katana,linkfinder,nuclei,chrome}.md` (stubs — real content in Tasks 4a-4d)
- Modify: `agent/tool_playbook.py`
- Test: `agent/tests/test_tool_playbook_render.py`

**Interfaces:**
- Produces:
  - `REQUIRED_SECTIONS: tuple = ("WHEN","INVOKE","READ","CONFIRM","PITFALLS","SOURCES")`
  - `IN_SCOPE_TOOLS: frozenset` (the 11 names above)
  - `CLIENT_SIDE_CLASSES: frozenset = frozenset({"xss","dom-xss","csrf"})`
  - `load_tool_playbook(tool: str) -> str` — body (frontmatter stripped); missing → `""`.
  - `playbook_sections(tool: str) -> dict[str,str]` — `{SECTION: text}` parsed from `## SECTION` headers.
  - `playbooks_for(vuln_class, fp: dict | None = None) -> list[str]` — ordered tool names for the class.
  - `render_playbooks(vuln_class, fp: dict | None = None, *, char_budget: int = 2400) -> str`
  - `playbook_classes() -> set[str]` — classes resolving to ≥1 existing playbook file.
  - Extended `VULN_CLASS_TOOLS` (see Step 3).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_tool_playbook_render.py
from amaterasu.agent import tool_playbook as tp


def test_every_in_scope_tool_has_playbook_with_all_sections():
    for tool in tp.IN_SCOPE_TOOLS:
        secs = tp.playbook_sections(tool)
        missing = [s for s in tp.REQUIRED_SECTIONS if s not in secs or not secs[s].strip()]
        assert not missing, f"{tool}.md missing/empty sections: {missing}"


def test_every_vuln_class_tool_resolves_to_a_playbook():
    for cls, tools in tp.VULN_CLASS_TOOLS.items():
        for t in tools:
            if t in tp.IN_SCOPE_TOOLS:            # shipped tools must have a playbook
                assert tp.load_tool_playbook(t), f"class {cls} tool {t} has no playbook body"


def test_playbooks_for_xss_includes_dalfox_and_chrome():
    got = tp.playbooks_for("xss")
    assert "dalfox" in got and "chrome" in got


def test_playbooks_for_sqli_includes_sqlmap():
    assert "sqlmap" in tp.playbooks_for("sqli")


def test_render_playbooks_none_class_is_empty():
    assert tp.render_playbooks(None) == ""


def test_render_playbooks_respects_char_budget_keeps_when_invoke():
    out = tp.render_playbooks("xss", char_budget=200)
    assert "WHEN" in out and "INVOKE" in out          # highest-priority sections kept
    assert len(out) <= 200 + 400                       # bounded (per-section header slack)


def test_missing_playbook_is_fail_soft():
    assert tp.load_tool_playbook("does_not_exist") == ""


def test_playbook_classes_nonempty():
    assert "xss" in tp.playbook_classes()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_tool_playbook_render.py -v`
Expected: FAIL — `AttributeError: module ... has no attribute 'IN_SCOPE_TOOLS'`.

- [ ] **Step 3: Add loader/renderer + catalog to `agent/tool_playbook.py`**

Append to `agent/tool_playbook.py` (after existing code). Also EXTEND the existing `VULN_CLASS_TOOLS` dict (lines ~53-57) to the mapping below.

```python
# --- per-tool playbooks (static files, mined offline) --------------------
import re as _re

REQUIRED_SECTIONS = ("WHEN", "INVOKE", "READ", "CONFIRM", "PITFALLS", "SOURCES")
IN_SCOPE_TOOLS = frozenset({
    "dalfox", "xsstrike", "sqlmap", "jwt_tool", "byp4xx", "arjun",
    "ffuf", "katana", "linkfinder", "nuclei", "chrome"})
CLIENT_SIDE_CLASSES = frozenset({"xss", "dom-xss", "csrf"})
# section render priority when trimming to char_budget (keep the actionable head)
_SECTION_PRIORITY = ("WHEN", "INVOKE", "CONFIRM", "READ", "PITFALLS", "SOURCES")

_PLAYBOOK_DIR = Path(__file__).resolve().parent / "playbooks"


@lru_cache(maxsize=32)
def load_tool_playbook(tool: str) -> str:
    """Body of agent/playbooks/<tool>.md (YAML frontmatter stripped). Missing/corrupt
    -> '' (fail-soft, never raises)."""
    try:
        raw = (_PLAYBOOK_DIR / f"{tool}.md").read_text(encoding="utf-8")
    except OSError:
        return ""
    if raw.startswith("---"):
        parts = raw.split("---", 2)
        if len(parts) == 3:
            return parts[2].strip()
    return raw.strip()


def playbook_sections(tool: str) -> dict:
    """Parse '## SECTION' blocks of a tool playbook into {SECTION: text}. {} if none."""
    body = load_tool_playbook(tool)
    if not body:
        return {}
    out: dict[str, str] = {}
    cur = None
    buf: list[str] = []
    for line in body.splitlines():
        m = _re.match(r"^##\s+([A-Z][A-Z ]+?)\s*$", line)
        if m:
            if cur:
                out[cur] = "\n".join(buf).strip()
            cur = m.group(1).strip()
            buf = []
        elif cur:
            buf.append(line)
    if cur:
        out[cur] = "\n".join(buf).strip()
    return out


def playbooks_for(vuln_class, fp: dict | None = None) -> list[str]:
    """Ordered tool names whose playbook serves this class. CLI tools filtered by the
    shipped catalog; chrome added for client-side classes (it is not a CLI tool)."""
    cls = (vuln_class or "").strip().lower()
    if not cls:
        return []
    catalog = _load_catalog(str(TOOLS_YAML))
    out: list[str] = []
    for t in VULN_CLASS_TOOLS.get(cls, []):
        if t == "chrome" or t in catalog:
            if t in IN_SCOPE_TOOLS and t not in out and load_tool_playbook(t):
                out.append(t)
    if cls in CLIENT_SIDE_CLASSES and "chrome" not in out and load_tool_playbook("chrome"):
        out.append("chrome")
    return out


def render_playbooks(vuln_class, fp: dict | None = None, *, char_budget: int = 2400) -> str:
    """Concatenated per-tool playbook blocks for a class, section-priority-trimmed to
    char_budget. '' when no class / no matching tool / no content."""
    tools = playbooks_for(vuln_class, fp)
    if not tools:
        return ""
    blocks: list[str] = []
    used = 0
    for tool in tools:
        secs = playbook_sections(tool)
        if not secs:
            continue
        lines = [f"## {tool}"]
        for sec in _SECTION_PRIORITY:
            text = secs.get(sec)
            if not text:
                continue
            chunk = f"### {sec}\n{text}"
            if used + len(chunk) > char_budget and sec not in ("WHEN", "INVOKE"):
                continue          # over budget: keep only the actionable head
            lines.append(chunk)
            used += len(chunk)
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks).strip()


def playbook_classes() -> set[str]:
    """Vuln classes that resolve to at least one existing in-scope playbook file."""
    return {cls for cls in VULN_CLASS_TOOLS if playbooks_for(cls)}
```

Replace the existing `VULN_CLASS_TOOLS` (lines ~53-57) with the extended mapping:

```python
VULN_CLASS_TOOLS: dict[str, list[str]] = {
    "sqli": ["sqlmap"], "xss": ["dalfox", "xsstrike", "chrome"],
    "dom-xss": ["dalfox", "chrome"], "wordpress": ["wpscan"],
    "idor": ["arjun", "x8"], "ssrf": ["nuclei"], "lfi": ["ffuf"],
    "rce": ["nuclei"], "open-redirect": ["nuclei"], "graphql": ["nuclei"],
    "auth-bypass": ["byp4xx", "jwt_tool"], "ato": ["jwt_tool"],
    "info-disclosure": ["katana", "linkfinder"],
}
```

- [ ] **Step 4: Create 11 stub playbook files**

Each stub has all six required sections with a one-line placeholder (real content lands in Tasks 4a-4d). Example `agent/playbooks/dalfox.md`:

```markdown
---
tool: dalfox
vuln_classes: [xss, dom-xss]
mcp: mcp__arsenal__arsenal_dalfox
tier: 2
profiles: [normal, stealth]
---
## WHEN
STUB — filled in Task 4a.

## INVOKE
STUB — filled in Task 4a.

## READ
STUB — filled in Task 4a.

## CONFIRM
STUB — filled in Task 4a.

## PITFALLS
STUB — filled in Task 4a.

## SOURCES
STUB — filled in Task 4a.
```

Create the analogous stub for each of: `xsstrike, sqlmap, jwt_tool, byp4xx, arjun, ffuf, katana, linkfinder, nuclei, chrome` (set `tool`, `vuln_classes`, `mcp` per tool; chrome `mcp: mcp__chrome__*`, `vuln_classes: [xss, dom-xss, csrf]`).

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_tool_playbook_render.py -v`
Expected: PASS (8 tests).

- [ ] **Step 6: Commit**

```bash
git add agent/tool_playbook.py agent/playbooks/ agent/tests/test_tool_playbook_render.py
git commit -m "feat(hunt): per-tool playbook loader/renderer + stub files (tool-guidance C1/C2)

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

---

## Task 2: Push playbooks into the hunt prompt (build_context)

**Files:**
- Modify: `agent/personas.py:build_context` (~205-238)
- Test: `agent/tests/test_playbook_injection.py`

**Interfaces:**
- Consumes: `tool_playbook.render_playbooks`, `personas._first_mappable`.
- Produces: `build_context(role, vuln_class)` output contains a `# TOOL PLAYBOOKS` block for hunt/auth_hunt when the class has playbooks; unchanged for other roles / None class.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_playbook_injection.py
from amaterasu.agent import personas as p


def test_hunt_context_injects_xss_tool_playbooks():
    ctx = p.build_context("hunt", "xss")
    assert "# TOOL PLAYBOOKS" in ctx
    assert "dalfox" in ctx and "chrome" in ctx
    assert "### INVOKE" in ctx


def test_hunt_context_root_class_none_has_no_playbooks():
    ctx = p.build_context("hunt", None)
    assert "# TOOL PLAYBOOKS" not in ctx


def test_triage_role_never_injects_playbooks():
    ctx = p.build_context("triage", "xss")
    assert "# TOOL PLAYBOOKS" not in ctx


def test_auth_hunt_injects_auth_tool_playbooks():
    ctx = p.build_context("auth_hunt", "auth-bypass")
    assert "# TOOL PLAYBOOKS" in ctx
    assert "byp4xx" in ctx or "jwt_tool" in ctx
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_playbook_injection.py -v`
Expected: FAIL — no `# TOOL PLAYBOOKS` block.

- [ ] **Step 3: Inject in `build_context`**

In `agent/personas.py`, inside `build_context`, after the `name_only` block and before `return "\n\n".join(parts)`, add:

```python
    if role in ("hunt", "auth_hunt") and vuln_class:
        from amaterasu.agent import tool_playbook as _tp
        pb = _tp.render_playbooks(_first_mappable(vuln_class))
        if pb:
            parts.append(
                "# TOOL PLAYBOOKS (drive these to CONFIRM this class — WHEN to reach, "
                "exact INVOKE, how to READ output, what CONFIRMS vs noise)\n" + pb)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_playbook_injection.py -v`
Expected: PASS (4 tests).

- [ ] **Step 5: Run the wiring regression (dispatch still builds a prompt)**

Run: `python3 -m pytest agent/tests/test_smoke_pipeline.py -q`
Expected: PASS (no regression in prompt assembly).

- [ ] **Step 6: Commit**

```bash
git add agent/personas.py agent/tests/test_playbook_injection.py
git commit -m "feat(hunt): push per-tool playbooks into hunt/auth_hunt prompt (tool-guidance C3)

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

---

## Task 3: Minimum-execution budget floor

**Files:**
- Modify: `agent/orchestrator.py:~922` (the `suspected = [...][:SPECIALIZED_PER_HOST]` slice)
- Test: `agent/tests/test_playbook_budget_floor.py`

**Interfaces:**
- Consumes: `tool_playbook.playbook_classes`.
- Produces: `orchestrator._retain_suspected(suspected_all, cap, playbook_classes) -> list[dict]` — top-`cap` non-sector suspected classes, plus any sliced-off class that has a tool playbook (bounded add-back).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_playbook_budget_floor.py
from amaterasu.agent import orchestrator as o


def test_retain_keeps_top_cap_when_no_playbook_overflow():
    susp = [{"vuln_class": "a"}, {"vuln_class": "b"}, {"vuln_class": "c"}]
    kept = o._retain_suspected(susp, cap=2, playbook_classes=set())
    assert [s["vuln_class"] for s in kept] == ["a", "b"]


def test_retain_adds_back_sliced_playbook_class():
    # xss is ranked 3rd, cap=2 would drop it; the floor adds it back.
    susp = [{"vuln_class": "a"}, {"vuln_class": "b"}, {"vuln_class": "xss"}]
    kept = o._retain_suspected(susp, cap=2, playbook_classes={"xss"})
    classes = [s["vuln_class"] for s in kept]
    assert classes[:2] == ["a", "b"] and "xss" in classes


def test_retain_drops_sector_intel():
    susp = [{"vuln_class": "sector-intel"}, {"vuln_class": "xss"}]
    kept = o._retain_suspected(susp, cap=5, playbook_classes={"xss"})
    assert all(s["vuln_class"] != "sector-intel" for s in kept)


def test_retain_no_duplicate_when_playbook_class_within_cap():
    susp = [{"vuln_class": "xss"}, {"vuln_class": "b"}]
    kept = o._retain_suspected(susp, cap=2, playbook_classes={"xss"})
    assert [s["vuln_class"] for s in kept].count("xss") == 1
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_playbook_budget_floor.py -v`
Expected: FAIL — `AttributeError: ... has no attribute '_retain_suspected'`.

- [ ] **Step 3: Add `_retain_suspected` and use it at the slice**

In `agent/orchestrator.py`, add the helper (near `_dedup_seen`, ~543):

```python
def _retain_suspected(suspected_all, cap, playbook_classes):
    """Top-`cap` non-sector suspected classes, plus any class sliced off by the cap
    that has a tool playbook (so an injected playbook is guaranteed a dispatch slot).
    Bounded: never exceeds cap + number of distinct playbook classes present."""
    non_sector = [s for s in suspected_all if s.get("vuln_class") != "sector-intel"]
    kept = non_sector[:cap]
    kept_classes = {s.get("vuln_class") for s in kept}
    for s in non_sector[cap:]:
        vc = s.get("vuln_class")
        if vc in playbook_classes and vc not in kept_classes:
            kept.append(s)
            kept_classes.add(vc)
    return kept
```

Replace the slice at ~922:

```python
        suspected = [s for s in sd.state.get("suspected", [])
                     if s.get("vuln_class") != "sector-intel"][:SPECIALIZED_PER_HOST]
```

with:

```python
        from amaterasu.agent import tool_playbook as _tp
        suspected = _retain_suspected(sd.state.get("suspected", []),
                                      SPECIALIZED_PER_HOST, _tp.playbook_classes())
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_playbook_budget_floor.py agent/tests/test_worklist_diversity.py -v`
Expected: PASS (floor tests + existing worklist diversity regression green).

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_playbook_budget_floor.py
git commit -m "feat(hunt): guarantee playbook classes a dispatch slot vs slice starvation (tool-guidance C5)

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

---

## Content-authoring tasks (4a–4d): mine + curate + write

Each of the next tasks replaces stub playbooks with mined, curated content. The mining
sources for EVERY tool (use all that have relevant material):

- **bugbountydaily RAG** — `python3 -m amaterasu.rag.build query "<tool or vuln-class technique>" --source bugbountydaily --k 8`; and grep the 619 posts: `grep -rilE "<tool>|<class>" knowledge-base/bugbountydaily/posts/`.
- **hexstrike** — `../hexstrike-ai/hexstrike_server.py` (param tables / decision engine), `../hexstrike-ai/README.md`.
- **recon-skills** — `../recon-skills/{recon,chains,auth}/`.
- **claude-bug-bounty** — `../claude-bug-bounty/skills/`, `../claude-bug-bounty/tools/{external_arsenal.sh,vuln_scanner.sh}`.
- **Claude-Red** — `../Claude-Red/Skills/`, `../Claude-Red/claude-skills.json`.
- **Internet + own KB** — WebSearch for current tool flags/known bypasses; own knowledge for the confirm-vs-noise gate.

**Authoring rules for every file:**
- Fill all six sections (`WHEN, INVOKE, READ, CONFIRM, PITFALLS, SOURCES`) with real, tool-specific content — no "STUB", no "TODO".
- INVOKE: exact MCP call (`mcp__arsenal__arsenal_<tool>` / chrome sequence) + normal & stealth variants; never a banned/DoS flag.
- CONFIRM: an explicit "NOT confirmation" list (mirror `skills/xss-hunting/SKILL.md`), grounded in a real report.
- SOURCES: cite the bugbountydaily post ids + ref files actually used.
- After writing each file, `python3 -m pytest agent/tests/test_tool_playbook_render.py -q` must stay green (schema enforced).

### Task 4a: XSS trio — dalfox, xsstrike, chrome

**Files:** `agent/playbooks/{dalfox,xsstrike,chrome}.md`

- [ ] **Step 1: Mine**

Run:
```bash
python3 -m amaterasu.rag.build query "dalfox reflected xss confirm param context" --source bugbountydaily --k 8
python3 -m amaterasu.rag.build query "DOM XSS source sink angular client-side confirm" --source bugbountydaily --k 8
grep -rilE "dalfox|xsstrike|dom xss|innerHTML|document\.location" knowledge-base/bugbountydaily/posts/ | head
```
Read `../Claude-Red/Skills/` XSS material + `../claude-bug-bounty/tools/vuln_scanner.sh` XSS probes. WebSearch: "dalfox flags confirm reflected context 2025", "chrome devtools MCP evaluate_script DOM XSS".

- [ ] **Step 2: Write `dalfox.md`**

Replace the stub with mined content. WHEN: reflected param on a server-rendered response, class=xss, after a curl reflection shows the marker unescaped. INVOKE: `mcp__arsenal__arsenal_dalfox` on the exact url+param; normal vs stealth (lower concurrency). READ: the reflected-context / PoC line. CONFIRM + NOT-confirmation list. PITFALLS: encoded/escaped reflection is not XSS. SOURCES.

- [ ] **Step 3: Write `xsstrike.md`**

WHEN: WAF/context cases dalfox misses. INVOKE: `mcp__arsenal__arsenal_xsstrike`. READ/CONFIRM/PITFALLS/SOURCES as mined.

- [ ] **Step 4: Write `chrome.md` (browser-flavored INVOKE)**

WHEN: client-side/DOM XSS on a JS-heavy SPA (curl returns the shell, sink is client-side). INVOKE as a SEQUENCE: `mcp__chrome__navigate_page` to the route with the payload in the fragment/param/field → `mcp__chrome__fill_form`/`click` to reach the sink → `mcp__chrome__evaluate_script` to read the DOM sink / detect the injected marker or `alert` → `mcp__chrome__take_snapshot` for evidence. READ: how to tell the payload executed in the DOM. CONFIRM: marker executed in a browser context (not merely present in HTML). PITFALLS: reflection in a `<script>`-escaped or text node is not execution. SOURCES.

- [ ] **Step 5: Verify schema + commit**

Run: `python3 -m pytest agent/tests/test_tool_playbook_render.py -q`
Expected: PASS.
```bash
git add agent/playbooks/dalfox.md agent/playbooks/xsstrike.md agent/playbooks/chrome.md
git commit -m "feat(playbooks): author XSS trio — dalfox/xsstrike/chrome (mined + curated)

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

### Task 4b: Injection — sqlmap, nuclei

**Files:** `agent/playbooks/{sqlmap,nuclei}.md`

- [ ] **Step 1: Mine**

```bash
python3 -m amaterasu.rag.build query "sqlmap confirm injectable param enumeration-safe" --source bugbountydaily --k 8
python3 -m amaterasu.rag.build query "nuclei confirm CVE template fingerprint match" --source bugbountydaily --k 6
grep -rilE "sqlmap|nuclei|union select|boolean blind" knowledge-base/bugbountydaily/posts/ | head
```
Read hexstrike sqlmap/nuclei param overrides (`hexstrike_server.py` — already ported into `PARAM_PROFILES`/`TECH_PARAM_OVERRIDES`; reflect those in INVOKE).

- [ ] **Step 2: Write `sqlmap.md`**

WHEN: a specific injectable param (error/boolean/time signal). INVOKE: `mcp__arsenal__arsenal_sqlmap` with `justification`; enumeration-safe only (`--batch --level=1 --risk=1`); NEVER row-dump/OS/file flags (they are refused). READ: injectable confirmation line. CONFIRM + NOT-confirmation. PITFALLS: a WAF 403 on `'` is not SQLi. SOURCES.

- [ ] **Step 3: Write `nuclei.md`**

WHEN: a fingerprinted CVE/misconfig lead on ONE url. INVOKE: `mcp__arsenal__arsenal_nuclei` targeted templates (tech tags from fingerprint). READ: matched-template line = proof. CONFIRM/PITFALLS/SOURCES.

- [ ] **Step 4: Verify schema + commit**

Run: `python3 -m pytest agent/tests/test_tool_playbook_render.py -q`
```bash
git add agent/playbooks/sqlmap.md agent/playbooks/nuclei.md
git commit -m "feat(playbooks): author injection tools — sqlmap/nuclei (mined + curated)

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

### Task 4c: Auth — jwt_tool, byp4xx

**Files:** `agent/playbooks/{jwt_tool,byp4xx}.md`

- [ ] **Step 1: Mine**

```bash
python3 -m amaterasu.rag.build query "JWT alg confusion none weak secret account takeover" --source bugbountydaily --k 8
python3 -m amaterasu.rag.build query "403 401 bypass forbidden path header method" --source bugbountydaily --k 8
```
Read `../recon-skills/auth/`, `../claude-bug-bounty/skills/` auth material.

- [ ] **Step 2: Write `jwt_tool.md`**

WHEN: a captured JWT + a class of auth-bypass/ato. INVOKE: `mcp__arsenal__arsenal_jwt_tool` (alg confusion, weak-key crack). READ/CONFIRM (forged token grants access) /PITFALLS/SOURCES.

- [ ] **Step 3: Write `byp4xx.md`**

WHEN: a 403/401 forbidden path worth bypassing. INVOKE: `mcp__arsenal__arsenal_byp4xx` on ONE path. READ/CONFIRM (bypass returns 200 with privileged content) /PITFALLS (a 200 soft-404 is not a bypass) /SOURCES.

- [ ] **Step 4: Verify schema + commit**

Run: `python3 -m pytest agent/tests/test_tool_playbook_render.py -q`
```bash
git add agent/playbooks/jwt_tool.md agent/playbooks/byp4xx.md
git commit -m "feat(playbooks): author auth tools — jwt_tool/byp4xx (mined + curated)

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

### Task 4d: Recon-lead — arjun, ffuf, katana, linkfinder

**Files:** `agent/playbooks/{arjun,ffuf,katana,linkfinder}.md`

- [ ] **Step 1: Mine**

```bash
python3 -m amaterasu.rag.build query "hidden parameter discovery arjun idor injection" --source bugbountydaily --k 6
python3 -m amaterasu.rag.build query "content discovery ffuf lfi path traversal endpoint" --source bugbountydaily --k 6
grep -rilE "katana|linkfinder|endpoints from js|hidden param" knowledge-base/bugbountydaily/posts/ | head
```
Read `../recon-skills/recon/`, `../Claude-Red/Skills/recon/`.

- [ ] **Step 2: Write the four files**

- `arjun.md` — WHEN: an endpoint likely to hide params (feeds IDOR/injection). INVOKE `mcp__arsenal__arsenal_arjun`. READ/CONFIRM (a discovered param that changes the response) /PITFALLS/SOURCES.
- `ffuf.md` — WHEN: content/endpoint discovery on a promising path (also lfi via wordlist). INVOKE `mcp__arsenal__arsenal_ffuf` normal/stealth. READ/CONFIRM/PITFALLS (mass-hit soft-404) /SOURCES.
- `katana.md` — WHEN: crawl ONE app for endpoints/params on a lead. INVOKE `mcp__arsenal__arsenal_katana`. READ/CONFIRM/PITFALLS/SOURCES.
- `linkfinder.md` — WHEN: extract endpoints from a specific JS file the hunter found. INVOKE `mcp__arsenal__arsenal_linkfinder`. READ/CONFIRM/PITFALLS/SOURCES.

- [ ] **Step 3: Verify schema + commit**

Run: `python3 -m pytest agent/tests/test_tool_playbook_render.py -q`
```bash
git add agent/playbooks/arjun.md agent/playbooks/ffuf.md agent/playbooks/katana.md agent/playbooks/linkfinder.md
git commit -m "feat(playbooks): author recon-lead tools — arjun/ffuf/katana/linkfinder (mined + curated)

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

---

## Task 5: Full-suite gate + Tier B eval verification

**Files:** none (verification only)

- [ ] **Step 1: Run the full agent suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all green, no regression).

- [ ] **Step 2: Cross-package suite**

Run: `python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`
Expected: PASS.

- [ ] **Step 3: Mock pipeline smoke — playbook rides the prompt**

Run: `python3 -m amaterasu.agent.orchestrator juice-shop.local --scope eval/scope --mock --phases recon,fingerprint,triage,hunt`
Expected: completes; no exception from playbook injection.

- [ ] **Step 4: Tier B eval (PAID — run only on request)**

Run: `PATH=~/gopath/bin:$PATH python3 -m amaterasu.eval.run_eval juice-shop --sha $(git rev-parse HEAD)`
Expected (acceptance): in `targets/localhost/localhost/events.jsonl`, `arsenal_dalfox` and/or `mcp__chrome__evaluate_script` calls > 0; in the eval json, `by_category["xss"].impact_rate` > 0 and overall `impact_rate` ≥ 0.23 (no regression). If chrome INVOKE fires but errors, check the 127.0.0.1:8888 proxy is up under `--burp off` (spec open risk).

- [ ] **Step 5: Commit eval artifacts**

```bash
git add eval/results/
git commit -m "eval(tool-guidance): Tier B run — dalfox/chrome fire on XSS, impact lift

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

---

## Self-Review Notes

- **Spec coverage:** C1 files → Task 1 Step 4 + Tasks 4a-4d; C2 loader/renderer → Task 1; C3 wiring → Task 2; C4 content-build → Tasks 4a-4d; C5 budget floor → Task 3. All five components covered.
- **Budget-vs-breadth reconciliation (spec open question):** `_retain_suspected` is additive over the existing `[:SPECIALIZED_PER_HOST]` slice and PB2a coverage slots — it only adds back sliced-off playbook classes, never removes an existing pick, so it cannot double-count against the breadth quota. Verified by `test_retain_no_duplicate_when_playbook_class_within_cap`.
- **char_budget:** default 2400; tune in Task 5 Step 4 if playbooks crowd the class skill.
- **chrome not in tools.yaml:** handled by the `t == "chrome"` branch in `playbooks_for` — the schema test still requires `chrome.md` via `IN_SCOPE_TOOLS`.
