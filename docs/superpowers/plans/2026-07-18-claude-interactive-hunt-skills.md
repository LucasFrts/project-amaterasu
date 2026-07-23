# Claude Interactive Hunt Skill Set Implementation Plan (Spec B)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A full standalone offensive skill set under `~/.claude/skills/bb-hunt/`, self-contained and hand-driven by Claude Code, plus one orchestration skill (`bb-parallel-hunt`) that runs amaterasu and Claude in parallel — Claude reading amaterasu's run data to potentiate the hunt.

**Architecture:** The set is tracked in-repo at `plugin/interactive-skills/bb-hunt/` (source of truth, versioned) and installed to `~/.claude/skills/bb-hunt/` by `plugin/interactive-skills/install.sh`. Each skill is a self-contained `SKILL.md` with Claude-Code frontmatter (`name` + trigger-rich `description`). `cross-attack-chains` is a vuln-chaining technique skill (compose confirmed findings → severity upgrade), NOT a router. Contextual "see also" cross-references link skills whose topics overlap. `bb-parallel-hunt` reads amaterasu run artifacts read-only (`targets/<apex>/events.jsonl`, `targets/<apex>/<sub>/state.json`).

**Tech Stack:** Markdown skills, bash install script, Python 3 + pytest for the load/cross-ref/orchestration-fixture tests.

## Global Constraints

- **B owns `~/.claude/skills/bb-hunt/` + the in-repo source `plugin/interactive-skills/`.** No amaterasu pipeline code changes (Spec A owns class promotion).
- Namespace is `bb-hunt/` to avoid colliding with the existing `~/.claude/skills/claude-red/` set.
- Claude-Code skill frontmatter: `name` (kebab, matches dir) + `description` (starts with a trigger clause: "Use when …"). Nothing else required.
- Recon-skills source root: `/home/lucas/projects/bug-bounty/recon-skills/`.
- Framework skills stay DEDICATED (`hunt-laravel`/`hunt-nodejs`/`hunt-nextjs`/`hunt-springboot`).
- Strip environment-specifics on port: agentiko-worker paths (`/root/output/...` → `<workdir>/...`), hard PT-BR-only report templates (keep PT-BR as an option, not a hardcode), fixed worker-container references.
- Tests run from INSIDE the amaterasu repo (`cd amaterasu && python3 -m pytest plugin/tests/...`).

## The 33 skills to port (source → `bb-hunt/<name>/`)

`recon/`: api-noauth-hunt, cache-attack, deep-invade, firebase-supabase-attack, jwt-attack, llm-prompt-injection, phpinfo-to-rce, web-enumeration
`chains/`: cross-attack-chains (Task 3, special)
`redteam/`: bug-bounty, bb-methodology, hunt-api-misconfig, hunt-ato, hunt-auth-bypass, hunt-business-logic, hunt-cache-poison, hunt-csrf, hunt-deserialization, hunt-dom, hunt-firebase, hunt-file-upload, hunt-idor, hunt-laravel, hunt-nodejs, hunt-nextjs, hunt-llm-ai, hunt-open-redirect, hunt-rce, hunt-sqli, hunt-nosqli, hunt-springboot, hunt-subdomain, hunt-supabase, hunt-websocket, hunt-xss, hunt-xxe, hunt-source-leak, enterprise-vpn-attack

---

### Task 1: Scaffold source tree + install script + load-verification test

**Files:**
- Create: `plugin/interactive-skills/install.sh`
- Create: `plugin/interactive-skills/README.md`
- Create: `plugin/interactive-skills/bb-hunt/.gitkeep`
- Test: `plugin/tests/test_interactive_skills.py` (create)

**Interfaces:**
- Produces: `install.sh` that symlinks/copies `plugin/interactive-skills/bb-hunt/*` → `~/.claude/skills/bb-hunt/*`; a pytest that validates every `SKILL.md` frontmatter.

- [ ] **Step 1: Write the failing test**

```python
# plugin/tests/test_interactive_skills.py
from pathlib import Path
import re

SRC = Path(__file__).resolve().parents[1] / "interactive-skills" / "bb-hunt"

def _frontmatter(md: str) -> dict:
    assert md.startswith("---"), "missing frontmatter"
    fm = md.split("---", 2)[1]
    out = {}
    for line in fm.splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip().strip('"')
    return out

def test_install_script_exists_and_is_executable():
    sh = SRC.parent / "install.sh"
    assert sh.exists()
    assert sh.stat().st_mode & 0o111, "install.sh must be executable"

def test_every_skill_has_valid_frontmatter():
    skills = list(SRC.glob("*/SKILL.md"))
    # populated by Task 2+; guard the invariant now so ports can't ship bad frontmatter
    for p in skills:
        fm = _frontmatter(p.read_text(encoding="utf-8"))
        assert fm.get("name") == p.parent.name, f"{p.parent.name}: name must match dir"
        desc = fm.get("description", "")
        assert len(desc) > 20, f"{p.parent.name}: description too short"
        assert re.search(r"use when", desc, re.I), f"{p.parent.name}: description needs a trigger clause"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest plugin/tests/test_interactive_skills.py -v`
Expected: FAIL — `install.sh` absent (skill-glob test passes vacuously until Task 2).

- [ ] **Step 3: Write install.sh + README + scaffold**

`plugin/interactive-skills/install.sh`:

```bash
#!/usr/bin/env bash
# Install the bb-hunt interactive skill set into ~/.claude/skills/bb-hunt/.
# Symlinks by default (edits in-repo propagate); pass --copy to hard-copy.
set -euo pipefail
SRC="$(cd "$(dirname "$0")/bb-hunt" && pwd)"
DST="${HOME}/.claude/skills/bb-hunt"
MODE="${1:-symlink}"
mkdir -p "$(dirname "$DST")"
if [ "$MODE" = "--copy" ]; then
  rm -rf "$DST"; cp -R "$SRC" "$DST"
else
  rm -rf "$DST"; ln -s "$SRC" "$DST"
fi
echo "Installed bb-hunt skills -> $DST ($MODE)"
ls "$DST" | sed 's/^/  - /'
```

`plugin/interactive-skills/README.md`: one paragraph — what bb-hunt is, that it's the tracked source for `~/.claude/skills/bb-hunt/`, and `./install.sh` to deploy.

Create `plugin/interactive-skills/bb-hunt/.gitkeep` (empty).

```bash
chmod +x plugin/interactive-skills/install.sh
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest plugin/tests/test_interactive_skills.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add plugin/interactive-skills/install.sh plugin/interactive-skills/README.md plugin/interactive-skills/bb-hunt/.gitkeep plugin/tests/test_interactive_skills.py
git commit -m "feat(bb-hunt): scaffold interactive skill source tree + install script + load test"
```

---

### Task 2: Port the 32 hunt/recon skills (parametric — one worked example, then the rest)

**Files:**
- Create: `plugin/interactive-skills/bb-hunt/<name>/SKILL.md` for each of the 32 non-chain skills listed above.
- Test: reuses `test_every_skill_has_valid_frontmatter` (Task 1) — now non-vacuous.

**Interfaces:**
- Consumes: the port procedure below.
- Produces: 32 self-contained skills with valid Claude-Code frontmatter.

**Port procedure (apply to every skill):**
1. `cp -R recon-skills/<path>/ plugin/interactive-skills/bb-hunt/<name>/` (copy assets too).
2. Replace the source frontmatter block with a Claude-Code block (see worked example).
3. Strip environment-specifics per Global Constraints.
4. Keep the full technique body (self-contained — do not thin it).

- [ ] **Step 1: Worked example — port `hunt-idor`**

`cp -R /home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-idor plugin/interactive-skills/bb-hunt/hunt-idor`

Replace its frontmatter with exactly:

```yaml
---
name: hunt-idor
description: "Use when hunting IDOR / broken object-level authorization on any target — API paths with numeric/UUID object ids, /users/{id}, /orders/{id}, GraphQL node(id:), multi-tenant SaaS. Cross-user object access, tenant traversal, and IDOR→ATO chains."
license: MIT
---
```

Then strip any `/root/output/...` paths and agentiko-worker assumptions from the body.

- [ ] **Step 2: Verify the worked example loads**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest plugin/tests/test_interactive_skills.py -k valid_frontmatter -v`
Expected: PASS (hunt-idor validates).

- [ ] **Step 3: Port the remaining 31 skills**

Apply the same procedure to each remaining name in the list (all of Task 2's set except `hunt-idor`, and excluding `cross-attack-chains` which is Task 3). For each, write a `description` that starts with "Use when …" and names the concrete triggers/signals for that class (mirror the specificity of the hunt-idor example). Framework skills stay dedicated (`hunt-laravel`/`nodejs`/`nextjs`/`springboot`).

- [ ] **Step 4: Verify all 32 load**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest plugin/tests/test_interactive_skills.py -v`
Expected: PASS — 32 skills validated (frontmatter name==dir, trigger clause present).

- [ ] **Step 5: Commit**

```bash
git add plugin/interactive-skills/bb-hunt
git commit -m "feat(bb-hunt): port 32 standalone interactive hunt/recon skills"
```

---

### Task 3: cross-attack-chains skill + contextual cross-references

**Files:**
- Create: `plugin/interactive-skills/bb-hunt/cross-attack-chains/SKILL.md`
- Modify: a defined set of ported skills to add "See also" links (the cross-reference map below)
- Test: `plugin/tests/test_interactive_skills.py` (extend — cross-ref integrity)

**Interfaces:**
- Consumes: the ported skill dirs from Task 2.
- Produces: the chaining skill + a validated cross-reference graph where every "See also" link resolves to an existing `bb-hunt/` skill.

**Cross-reference map (topic overlap → bidirectional "See also"):**
- `hunt-idor` ↔ `hunt-api-misconfig` (object ids on unauth APIs), `hunt-business-logic` (IDOR→financial)
- `phpinfo-to-rce` → `hunt-rce`, `hunt-source-leak`
- `hunt-firebase` ↔ `firebase-supabase-attack`; `hunt-supabase` ↔ `firebase-supabase-attack`
- `hunt-dom` ↔ `hunt-xss`
- `hunt-ato` ↔ `hunt-auth-bypass`, `jwt-attack`
- `hunt-cache-poison` ↔ `cache-attack`
- `hunt-llm-ai` ↔ `llm-prompt-injection`
- every skill above → `cross-attack-chains` (compose confirmed findings)

- [ ] **Step 1: Write the failing cross-ref test**

```python
# append to plugin/tests/test_interactive_skills.py
def test_cross_references_resolve():
    dirs = {p.name for p in SRC.iterdir() if (p / "SKILL.md").exists()}
    assert "cross-attack-chains" in dirs
    import re as _re
    for p in SRC.glob("*/SKILL.md"):
        body = p.read_text(encoding="utf-8")
        # "See also" bullets reference sibling skills by **name**
        for m in _re.finditer(r"See also.*?(?=\n#|\Z)", body, _re.S | _re.I):
            for ref in _re.findall(r"\*\*([a-z0-9-]+)\*\*", m.group(0)):
                if ref in {"see", "also"}:
                    continue
                assert ref in dirs, f"{p.parent.name}: dangling See-also ref {ref}"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest plugin/tests/test_interactive_skills.py -k cross_references -v`
Expected: FAIL — `cross-attack-chains` dir absent.

- [ ] **Step 3: Create cross-attack-chains + add See-also blocks**

`cp -R /home/lucas/projects/bug-bounty/recon-skills/chains/cross-attack-chains plugin/interactive-skills/bb-hunt/cross-attack-chains`, replace frontmatter:

```yaml
---
name: cross-attack-chains
description: "Use when you have 2+ confirmed findings and want to compose them into a higher-severity chain (e.g. CORS + open-registration → ATO, SSRF → cloud-metadata → RCE). Finding inventory, chain-viability assessment, severity-upgrade matrix, chain reporting. Not a router — a technique for combining vulns into impact."
license: MIT
---
```

For each pair in the cross-reference map, append (if absent) a `## See also` section to the skill body with bullets like:

```markdown
## See also
- **hunt-api-misconfig** — same object-id surface on unauthenticated APIs.
- **hunt-business-logic** — escalate an IDOR into financial impact.
- **cross-attack-chains** — compose this finding with others for a severity upgrade.
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest plugin/tests/test_interactive_skills.py -v`
Expected: PASS — all See-also refs resolve.

- [ ] **Step 5: Commit**

```bash
git add plugin/interactive-skills/bb-hunt plugin/tests/test_interactive_skills.py
git commit -m "feat(bb-hunt): add cross-attack-chains skill + contextual cross-references"
```

---

### Task 4: `bb-parallel-hunt` orchestration skill

**Files:**
- Create: `plugin/interactive-skills/bb-hunt/bb-parallel-hunt/SKILL.md`
- Create: `plugin/interactive-skills/bb-hunt/bb-parallel-hunt/read_run.py` (read-only helper the skill invokes)
- Test: `plugin/tests/test_parallel_hunt.py` (create — fixture-driven)

**Interfaces:**
- Consumes: amaterasu run artifacts — `targets/<apex>/events.jsonl` (via `amaterasu.agent.telemetry.parse_events`), `targets/<apex>/<sub>/state.json`.
- Produces: `read_run.py summarize <apex_dir>` → JSON `{covered_classes, covered_urls, stalled_leads, findings}` that the skill uses to dedup and pick judgment-heavy leads. Read-only; never writes amaterasu state.

- [ ] **Step 1: Write the failing test**

```python
# plugin/tests/test_parallel_hunt.py
import json, subprocess, sys
from pathlib import Path

HELPER = (Path(__file__).resolve().parents[1]
          / "interactive-skills" / "bb-hunt" / "bb-parallel-hunt" / "read_run.py")

def _make_run(tmp_path):
    apex = tmp_path / "example.com"
    (apex / "www.example.com").mkdir(parents=True)
    events = [
        {"type": "hunt_verdict", "host": "www.example.com",
         "detail": {"outcome": "killed", "vuln_class": "xss", "lead_key": "u1"}},
        {"type": "finding", "host": "www.example.com",
         "detail": {"vuln_class": "idor", "confirmed": True}},
    ]
    (apex / "events.jsonl").write_text("\n".join(json.dumps(e) for e in events))
    (apex / "www.example.com" / "state.json").write_text(json.dumps(
        {"tested": ["https://www.example.com/a|q|xss"], "candidates": []}))
    return apex

def test_summarize_reports_covered_and_findings(tmp_path):
    apex = _make_run(tmp_path)
    out = subprocess.run([sys.executable, str(HELPER), "summarize", str(apex)],
                         capture_output=True, text=True, check=True)
    data = json.loads(out.stdout)
    assert "xss" in data["covered_classes"]
    assert any(f["vuln_class"] == "idor" for f in data["findings"])
    assert "https://www.example.com/a|q|xss" in data["covered_urls"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest plugin/tests/test_parallel_hunt.py -v`
Expected: FAIL — `read_run.py` absent.

- [ ] **Step 3: Write read_run.py**

```python
#!/usr/bin/env python3
"""Read-only summary of an amaterasu run for parallel hand-hunting. Never writes
amaterasu state. Usage: read_run.py summarize <targets/apex_dir>"""
import json, sys
from pathlib import Path

def _events(apex: Path):
    p = apex / "events.jsonl"
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out

def summarize(apex: Path) -> dict:
    events = _events(apex)
    covered_classes, findings = set(), []
    for e in events:
        d = e.get("detail", {}) or {}
        if d.get("vuln_class"):
            covered_classes.add(d["vuln_class"])
        if e.get("type") == "finding":
            findings.append({"vuln_class": d.get("vuln_class"),
                             "confirmed": bool(d.get("confirmed")), "host": e.get("host")})
    covered_urls, stalled = set(), []
    for sj in apex.glob("*/state.json"):
        try:
            st = json.loads(sj.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        covered_urls.update(st.get("tested", []))
    return {"covered_classes": sorted(covered_classes),
            "covered_urls": sorted(covered_urls),
            "stalled_leads": stalled,
            "findings": findings}

if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "summarize":
        print(json.dumps(summarize(Path(sys.argv[2])), indent=2))
    else:
        sys.exit("usage: read_run.py summarize <apex_dir>")
```

- [ ] **Step 4: Write the SKILL.md**

`plugin/interactive-skills/bb-hunt/bb-parallel-hunt/SKILL.md`:

```yaml
---
name: bb-parallel-hunt
description: "Use when running amaterasu and Claude together on the same target. Launch amaterasu autonomously, read its run data (events.jsonl / state.json) read-only, dedup against surface it already covered, and hand-hunt the judgment-heavy leads it punts (business logic, multi-step chains). Feeds findings back without racing amaterasu."
license: MIT
---
```

Body covers, in order: (1) launch amaterasu (`python3 -m amaterasu.agent.orchestrator <apex> --scope <dir>` from the PARENT dir); (2) `python3 read_run.py summarize targets/<apex>` to get covered classes/urls + findings; (3) dedup rule — skip any `covered_urls`/`covered_classes` amaterasu already cleared; (4) focus Claude on judgment-heavy classes (business-logic, chains, auth flows) using the sibling `bb-hunt/*` skills; (5) never write amaterasu state — keep Claude's own notes; (6) compose confirmed findings via `cross-attack-chains`. Reference the relevant `amaterasu:*` skills where amaterasu already owns a class.

- [ ] **Step 5: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest plugin/tests/test_parallel_hunt.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add plugin/interactive-skills/bb-hunt/bb-parallel-hunt plugin/tests/test_parallel_hunt.py
git commit -m "feat(bb-hunt): bb-parallel-hunt orchestration skill + read-only run summarizer"
```

---

### Task 5: Install, load in a real session, final verification

**Files:**
- No new files — deploys and gates the whole spec.

- [ ] **Step 1: Full interactive-skills suite**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest plugin/tests/test_interactive_skills.py plugin/tests/test_parallel_hunt.py -v`
Expected: all green — 34 skills (32 + cross-attack-chains + bb-parallel-hunt) validate, cross-refs resolve, summarizer works.

- [ ] **Step 2: Install to ~/.claude/skills**

Run: `/home/lucas/projects/bug-bounty/amaterasu/plugin/interactive-skills/install.sh`
Expected: prints `Installed bb-hunt skills -> ~/.claude/skills/bb-hunt (symlink)` and lists 34 dirs.

- [ ] **Step 3: Verify the install target loads**

Run: `test -e ~/.claude/skills/bb-hunt/bb-parallel-hunt/SKILL.md && echo OK`
Expected: `OK`.

- [ ] **Step 4: Count check**

Run: `ls ~/.claude/skills/bb-hunt | wc -l`
Expected: `34`.

- [ ] **Step 5: Commit (if any tracked change remains)**

```bash
git add -A plugin/interactive-skills plugin/tests
git commit -m "chore(bb-hunt): final verification — 34 interactive skills installable" || echo "nothing to commit"
```

---

## Self-Review

- **Spec coverage:** B1 port + normalize (Tasks 1-2) ✓; B2 chaining — cross-attack-chains as technique skill + contextual cross-refs (Task 3) ✓; B3 orchestration skill reading run data (Task 4) ✓; B4 install + load verification (Tasks 1, 5) ✓.
- **Placeholder scan:** install.sh, read_run.py, all tests, and the exact frontmatter blocks are complete real content; the 31-skill port (Task 2 Step 3) is mechanical repetition of the fully-worked hunt-idor example (Steps 1-2) — the procedure + example are the honest representation, not a placeholder.
- **Type consistency:** `read_run.py summarize <apex_dir>` returns `{covered_classes, covered_urls, stalled_leads, findings}` in both the helper and the test; `SRC` = `plugin/interactive-skills/bb-hunt`; frontmatter `name`==dir enforced everywhere; namespace `bb-hunt/` used consistently.
- **Open spec question resolved:** source tracked in-repo at `plugin/interactive-skills/bb-hunt/` and installed via `install.sh` (versioned + reproducible); namespace `bb-hunt` avoids the `claude-red` collision.
- **Boundary check:** no amaterasu `agent/` pipeline code touched (class promotion is Spec A); `read_run.py` is read-only against run artifacts.
