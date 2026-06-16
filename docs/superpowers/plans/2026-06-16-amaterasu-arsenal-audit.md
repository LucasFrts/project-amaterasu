# amaterasu Arsenal Audit & Manifest (A1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Audit every hacking asset in the workspace, cluster them into ~40-60 canonical capabilities, and record adopt/merge/rewrite/drop decisions into a machine-readable `manifest.yaml`, backed by an `extract.py` inventory tool and an `audit.py` validator/coverage tool.

**Architecture:** `extract.py` walks all sources via per-layout parsers → `raw_inventory.json`. A human/AI authoring pass clusters those assets and writes decisions into `manifest.yaml`. `audit.py` validates the manifest (schema + orphans) and reports impact-first coverage. Parsers and audit checks are pure and fixture-tested; the manifest is data, gated by `audit` passing and user review.

**Tech Stack:** Python 3.10, `pyyaml` (installed), reuses `amaterasu.rag.tag` for vuln-class inference, `pytest`.

**Conventions:**
- All modules start with `from __future__ import annotations`.
- Use `python3` (only python3 on PATH); pytest via `python3 -m pytest`.
- Run from repo root `/home/lucas/projects/bug-bounty` so `amaterasu.*` resolves.
- Branch is `amaterasu/arsenal-audit` (has C / `amaterasu.rag.tag`). Do NOT create a new branch.
- `raw_inventory.json` is generated (gitignored); `manifest.yaml` is committed.

---

### Task 1: Skeleton + models + config

**Files:**
- Create: `amaterasu/arsenal/__init__.py`
- Create: `amaterasu/arsenal/tests/__init__.py`
- Create: `amaterasu/arsenal/tests/fixtures/.gitkeep`
- Create: `amaterasu/arsenal/models.py`
- Create: `amaterasu/arsenal/config.py`
- Modify: `.gitignore`

- [ ] **Step 1: Create package init files**

`amaterasu/arsenal/__init__.py`:
```python
"""amaterasu Arsenal — capability audit & manifest (sub-project A1)."""
```
`amaterasu/arsenal/tests/__init__.py`: empty. `amaterasu/arsenal/tests/fixtures/.gitkeep`: empty.

- [ ] **Step 2: Write `models.py`**

```python
"""Data models for the arsenal audit."""
from __future__ import annotations

from dataclasses import dataclass, field

DECISIONS = {"adopt", "merge", "rewrite", "drop"}
KINDS = {"skill", "tool", "command", "agent", "reference",
         "methodology", "template", "data"}


@dataclass
class RawAsset:
    id: str                       # "<short>/<name>", stable + unique
    source: str
    path: str
    name: str
    description: str | None
    vuln_class: str | None
    category: str | None
    has_code: bool
    has_tooling: bool
    kind: str


@dataclass
class Capability:
    id: str
    category: str | None
    impact_tier: int
    members: list[str]
    decision: str
    vuln_class: str | None = None
    canonical: str | None = None
    merge_from: list[str] = field(default_factory=list)
    rationale: str = ""
    target: str | None = None
```

- [ ] **Step 3: Write `config.py`**

```python
"""Sources registry + paths for the arsenal audit."""
from __future__ import annotations

from pathlib import Path

WORKSPACE = Path(".")                       # repo root (CWD at runtime)
ARSENAL_DIR = Path("amaterasu/arsenal")
RAW_INVENTORY = ARSENAL_DIR / "raw_inventory.json"
MANIFEST = ARSENAL_DIR / "manifest.yaml"

# High-impact vuln classes the coverage audit must not leave uncovered.
HIGH_IMPACT_CLASSES = {
    "rce", "command-injection", "deserialization",
    "ssrf", "sqli", "auth-bypass", "idor", "ssti",
}

# Each entry: how to walk one source location.
#   root:     path relative to WORKSPACE
#   source:   long source name (for provenance)
#   short:    id prefix
#   parser:   key into extract.PARSERS
#   glob:     glob under root (ignored for parser "tool_dir")
#   category: fixed category, or None to infer
#   kind:     RawAsset.kind for assets from this source
SOURCES = [
    {"root": "claude-bug-bounty/skills", "source": "claude-bug-bounty", "short": "cbb",
     "parser": "yaml_skill", "glob": "*/SKILL.md", "category": None, "kind": "skill"},
    {"root": "claude-bug-bounty/commands", "source": "claude-bug-bounty", "short": "cbb",
     "parser": "command", "glob": "*.md", "category": "command", "kind": "command"},
    {"root": "claude-bug-bounty/agents", "source": "claude-bug-bounty", "short": "cbb",
     "parser": "command", "glob": "*.md", "category": "agent", "kind": "agent"},
    {"root": "Claude-BugHunter/skills", "source": "Claude-BugHunter", "short": "bughunter",
     "parser": "yaml_skill", "glob": "*/SKILL.md", "category": None, "kind": "skill"},
    {"root": "Claude-BugHunter/commands", "source": "Claude-BugHunter", "short": "bughunter",
     "parser": "command", "glob": "*.md", "category": "command", "kind": "command"},
    {"root": "Claude-Red/Skills", "source": "Claude-Red", "short": "claude-red",
     "parser": "redteam_skill", "glob": "*/*/SKILL.md", "category": None, "kind": "skill"},
    {"root": "bug-reaper-main/references/vulnerabilities", "source": "bug-reaper-main",
     "short": "bug-reaper", "parser": "markdown_doc", "glob": "*.md",
     "category": "vuln-ref", "kind": "reference"},
    {"root": "bug-reaper-main/references/platforms", "source": "bug-reaper-main",
     "short": "bug-reaper", "parser": "markdown_doc", "glob": "*.md",
     "category": "platform", "kind": "reference"},
    {"root": "data/methodology", "source": "data", "short": "data",
     "parser": "markdown_doc", "glob": "*.md", "category": "methodology", "kind": "methodology"},
    {"root": "data/docs", "source": "data", "short": "data",
     "parser": "markdown_doc", "glob": "*.md", "category": "reference", "kind": "reference"},
    {"root": "tooling", "source": "tooling", "short": "tooling",
     "parser": "tool_dir", "glob": "*", "category": "utility", "kind": "tool"},
    {"root": "scripts", "source": "scripts", "short": "scripts",
     "parser": "script_file", "glob": "*.py", "category": "utility", "kind": "tool"},
    {"root": "scripts", "source": "scripts", "short": "scripts",
     "parser": "script_file", "glob": "*.sh", "category": "utility", "kind": "tool"},
]
```

- [ ] **Step 4: Ignore generated inventory in git**

Append to `.gitignore`:
```
# amaterasu arsenal generated inventory (rebuild via python3 -m amaterasu.arsenal.extract)
amaterasu/arsenal/raw_inventory.json
```

- [ ] **Step 5: Verify imports**

Run: `python3 -c "from amaterasu.arsenal import config, models; print(len(config.SOURCES), len(models.DECISIONS))"`
Expected: `13 4`

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/arsenal/__init__.py amaterasu/arsenal/tests/__init__.py \
        amaterasu/arsenal/tests/fixtures/.gitkeep amaterasu/arsenal/models.py \
        amaterasu/arsenal/config.py .gitignore
git commit -m "feat(arsenal): skeleton, models, sources registry"
```

---

### Task 2: Markdown parsers + inference helpers (PURE)

**Files:**
- Create: `amaterasu/arsenal/parsers.py`
- Test: `amaterasu/arsenal/tests/test_parsers.py`

These four parsers + the two inference helpers are pure (read a file path, return a `RawAsset`). Each must degrade gracefully — a missing field becomes `None`, never a crash.

- [ ] **Step 1: Write the failing tests**

`amaterasu/arsenal/tests/test_parsers.py`:
```python
from amaterasu.arsenal.parsers import (
    infer_vuln_class, parse_yaml_skill, parse_redteam_skill,
    parse_markdown_doc, parse_command,
)

YAML_SKILL = '''---
name: hunt-ssrf
description: "Hunt SSRF — server-side request forgery to internal metadata and RCE."
report_count: 12
---

# HUNT-SSRF
body
'''

REDTEAM_SKILL = '''# SKILL: OAuth Security Testing

## Metadata
- **Skill Name**: oauth-attacks
- **Folder**: offensive-oauth
- **Source**: https://example/oauth.md

## Description
OAuth 2.0 attack checklist: redirect_uri bypass, CSRF on OAuth flow, token leakage.

## Trigger Phrases
...
'''

MARKDOWN_DOC = '''# HTTP Request Smuggling — Hunting Methodology

When a front-end and back-end disagree on request boundaries, an attacker can smuggle a request.

## Next section
more
'''

COMMAND = '''---
description: Pick up a previous hunt on a target. Usage: /pickup target.com
---

# /pickup
'''


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_infer_vuln_class_hits_and_misses():
    assert infer_vuln_class("server-side request forgery here") == "ssrf"
    assert infer_vuln_class("nothing exploitable") is None


def test_parse_yaml_skill(tmp_path):
    p = _write(tmp_path, "SKILL.md", YAML_SKILL)
    a = parse_yaml_skill(p, "Claude-BugHunter", "bughunter", None, "skill")
    assert a.id == "bughunter/hunt-ssrf"
    assert a.name == "hunt-ssrf"
    assert "server-side request forgery" in a.description
    assert a.vuln_class == "ssrf"
    assert a.kind == "skill"


def test_parse_yaml_skill_missing_frontmatter_degrades(tmp_path):
    d = tmp_path / "mything"
    d.mkdir()
    p = d / "SKILL.md"
    p.write_text("# no frontmatter here\nbody", encoding="utf-8")
    a = parse_yaml_skill(p, "src", "cbb", None, "skill")
    assert a.name == "mything"        # falls back to parent dir name
    assert a.description is None
    assert a.vuln_class is None


def test_parse_redteam_skill(tmp_path):
    # emulate the Skills/<cat>/<folder>/SKILL.md layout for category inference
    nested = tmp_path / "Skills" / "auth" / "offensive-oauth"
    nested.mkdir(parents=True)
    p = nested / "SKILL.md"
    p.write_text(REDTEAM_SKILL, encoding="utf-8")
    a = parse_redteam_skill(p, "Claude-Red", "claude-red", None, "skill")
    assert a.name == "oauth-attacks"
    assert a.category == "auth"        # from path
    assert "redirect_uri bypass" in a.description


def test_parse_markdown_doc(tmp_path):
    p = _write(tmp_path, "request-smuggling.md", MARKDOWN_DOC)
    a = parse_markdown_doc(p, "bug-reaper-main", "bug-reaper", "vuln-ref", "reference")
    assert a.name == "request-smuggling"   # from filename stem
    assert a.description.startswith("When a front-end")
    assert a.category == "vuln-ref"
    assert a.kind == "reference"


def test_parse_command(tmp_path):
    p = _write(tmp_path, "pickup.md", COMMAND)
    a = parse_command(p, "claude-bug-bounty", "cbb", "command", "command")
    assert a.id == "cbb/pickup"
    assert a.description.startswith("Pick up a previous hunt")
    assert a.kind == "command"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_parsers.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.arsenal.parsers'`

- [ ] **Step 3: Write `parsers.py`**

```python
"""Per-source-layout parsers turning an asset file into a RawAsset. PURE."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from amaterasu.arsenal.models import RawAsset
from amaterasu.rag.tag import tag_document

_YAML_FM = re.compile(r"^---\n(.*?)\n---\n(.*)$", re.S)


def infer_vuln_class(text: str | None) -> str | None:
    """First vuln class matched by the shared C tag dictionary, or None."""
    classes, _ = tag_document("", text or "", None, None)
    return classes[0] if classes else None


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _build(source: str, short: str, path: Path, name: str,
           description: str | None, category: str | None, kind: str,
           has_code: bool = False, has_tooling: bool = False) -> RawAsset:
    vuln_class = infer_vuln_class(f"{name} {description or ''}")
    return RawAsset(
        id=f"{short}/{name}",
        source=source, path=str(path), name=name,
        description=description, vuln_class=vuln_class, category=category,
        has_code=has_code, has_tooling=has_tooling, kind=kind,
    )


def parse_yaml_skill(path: Path, source: str, short: str,
                     category: str | None, kind: str) -> RawAsset:
    text = _read(path)
    m = _YAML_FM.match(text)
    fm = {}
    if m:
        try:
            fm = yaml.safe_load(m.group(1)) or {}
        except yaml.YAMLError:
            fm = {}
    name = fm.get("name") or path.parent.name
    return _build(source, short, path, name, fm.get("description"), category, kind)


def parse_redteam_skill(path: Path, source: str, short: str,
                        category: str | None, kind: str) -> RawAsset:
    text = _read(path)
    name = None
    m = re.search(r"\*\*Skill Name\*\*:\s*(.+)", text)
    if m:
        name = m.group(1).strip()
    if not name:
        m = re.search(r"^#\s*SKILL:\s*(.+)$", text, re.M)
        name = m.group(1).strip() if m else path.parent.name
    desc = None
    m = re.search(r"##\s*Description\s*\n+(.+?)(?:\n##|\Z)", text, re.S)
    if m:
        desc = " ".join(m.group(1).split())
    if category is None and "Skills" in path.parts:
        i = path.parts.index("Skills")
        if i + 1 < len(path.parts):
            category = path.parts[i + 1]
    return _build(source, short, path, name, desc, category, kind)


def parse_markdown_doc(path: Path, source: str, short: str,
                       category: str | None, kind: str) -> RawAsset:
    text = _read(path)
    name = path.stem
    m = re.search(r"^#\s+(.+)$", text, re.M)
    body = text[m.end():] if m else text
    para = next((p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()), None)
    desc = " ".join(para.split()) if para else None
    return _build(source, short, path, name, desc, category, kind)


def parse_command(path: Path, source: str, short: str,
                  category: str | None, kind: str) -> RawAsset:
    text = _read(path)
    m = _YAML_FM.match(text)
    fm = {}
    if m:
        try:
            fm = yaml.safe_load(m.group(1)) or {}
        except yaml.YAMLError:
            fm = {}
    return _build(source, short, path, path.stem, fm.get("description"), category, kind)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_parsers.py -v`
Expected: PASS (6 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/arsenal/parsers.py amaterasu/arsenal/tests/test_parsers.py
git commit -m "feat(arsenal): markdown/skill parsers + vuln-class inference"
```

---

### Task 3: Tool/script parsers + walker + extract CLI

**Files:**
- Create: `amaterasu/arsenal/extract.py`
- Test: `amaterasu/arsenal/tests/test_extract.py`

- [ ] **Step 1: Write the failing tests**

`amaterasu/arsenal/tests/test_extract.py`:
```python
import json

from amaterasu.arsenal.extract import parse_tool_dir, parse_script, walk, write_inventory


def test_parse_tool_dir(tmp_path):
    d = tmp_path / "XSStrike"
    d.mkdir()
    (d / "README.md").write_text("# XSStrike\n\nAdvanced XSS detection suite.", encoding="utf-8")
    a = parse_tool_dir(d, "tooling", "tooling", "utility", "tool")
    assert a.id == "tooling/XSStrike"
    assert a.kind == "tool"
    assert a.has_code is True
    assert a.has_tooling is True
    assert "XSS detection" in a.description


def test_parse_script(tmp_path):
    p = tmp_path / "recon_pipeline.py"
    p.write_text("# recon pipeline\nprint('x')", encoding="utf-8")
    a = parse_script(p, "scripts", "scripts", "utility", "tool")
    assert a.id == "scripts/recon_pipeline"
    assert a.has_code is True
    assert a.kind == "tool"


def test_walk_over_fake_tree(tmp_path, monkeypatch):
    # one yaml skill + one markdown doc, via a minimal SOURCES override
    skills = tmp_path / "lib" / "skills" / "hunt-ssrf"
    skills.mkdir(parents=True)
    (skills / "SKILL.md").write_text(
        '---\nname: hunt-ssrf\ndescription: "SSRF to RCE"\n---\nbody', encoding="utf-8")
    refs = tmp_path / "refs"
    refs.mkdir()
    (refs / "idor.md").write_text("# IDOR\n\nInsecure direct object reference.", encoding="utf-8")

    sources = [
        {"root": "lib/skills", "source": "Lib", "short": "lib",
         "parser": "yaml_skill", "glob": "*/SKILL.md", "category": None, "kind": "skill"},
        {"root": "refs", "source": "Refs", "short": "refs",
         "parser": "markdown_doc", "glob": "*.md", "category": "vuln-ref", "kind": "reference"},
        {"root": "nonexistent", "source": "X", "short": "x",
         "parser": "markdown_doc", "glob": "*.md", "category": None, "kind": "reference"},
    ]
    assets = walk(sources=sources, workspace=tmp_path)
    ids = [a.id for a in assets]
    assert ids == sorted(ids)                  # stable sort
    assert "lib/hunt-ssrf" in ids
    assert "refs/idor" in ids
    assert len(assets) == 2                     # missing root skipped, no crash


def test_write_inventory_roundtrip(tmp_path, monkeypatch):
    from amaterasu.arsenal.models import RawAsset
    out = tmp_path / "raw.json"
    monkeypatch.setattr("amaterasu.arsenal.extract.RAW_INVENTORY", out)
    a = RawAsset(id="lib/x", source="L", path="p", name="x", description=None,
                 vuln_class=None, category=None, has_code=False, has_tooling=False, kind="skill")
    write_inventory([a])
    data = json.loads(out.read_text())
    assert data[0]["id"] == "lib/x"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_extract.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.arsenal.extract'`

- [ ] **Step 3: Write `extract.py`**

```python
"""Walk all sources -> RawAsset list -> raw_inventory.json."""
from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

from amaterasu.arsenal.config import RAW_INVENTORY, SOURCES, WORKSPACE
from amaterasu.arsenal.models import RawAsset
from amaterasu.arsenal.parsers import (
    parse_command, parse_markdown_doc, parse_redteam_skill, parse_yaml_skill,
    infer_vuln_class, _read,
)


def _first_para(text: str) -> str | None:
    import re
    m = re.search(r"^#\s+(.+)$", text, re.M)
    body = text[m.end():] if m else text
    para = next((p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()), None)
    return " ".join(para.split()) if para else None


def parse_tool_dir(path: Path, source: str, short: str,
                   category: str | None, kind: str) -> RawAsset:
    desc = None
    readmes = sorted(path.glob("README*"))
    if readmes:
        desc = _first_para(_read(readmes[0]))
    return RawAsset(
        id=f"{short}/{path.name}", source=source, path=str(path), name=path.name,
        description=desc, vuln_class=infer_vuln_class(f"{path.name} {desc or ''}"),
        category=category, has_code=True, has_tooling=True, kind=kind)


def parse_script(path: Path, source: str, short: str,
                 category: str | None, kind: str) -> RawAsset:
    return RawAsset(
        id=f"{short}/{path.stem}", source=source, path=str(path), name=path.stem,
        description=None, vuln_class=infer_vuln_class(path.stem),
        category=category, has_code=True, has_tooling=True, kind=kind)


PARSERS = {
    "yaml_skill": parse_yaml_skill,
    "redteam_skill": parse_redteam_skill,
    "markdown_doc": parse_markdown_doc,
    "command": parse_command,
    "tool_dir": parse_tool_dir,
    "script_file": parse_script,
}


def walk(sources=SOURCES, workspace: Path = WORKSPACE) -> list[RawAsset]:
    assets: list[RawAsset] = []
    for entry in sources:
        root = workspace / entry["root"]
        if not root.exists():
            continue
        fn = PARSERS[entry["parser"]]
        if entry["parser"] == "tool_dir":
            paths = [p for p in sorted(root.iterdir()) if p.is_dir()]
        else:
            paths = sorted(root.glob(entry["glob"]))
        for p in paths:
            try:
                assets.append(fn(p, entry["source"], entry["short"],
                                 entry.get("category"), entry.get("kind", "skill")))
            except Exception as exc:  # never let one bad asset abort the walk
                print(f"skip {p}: {type(exc).__name__}: {exc}", file=sys.stderr)
    # de-dup by id (first wins), then sort for stable output
    seen: dict[str, RawAsset] = {}
    for a in assets:
        seen.setdefault(a.id, a)
    return sorted(seen.values(), key=lambda a: a.id)


def write_inventory(assets: list[RawAsset]) -> None:
    RAW_INVENTORY.parent.mkdir(parents=True, exist_ok=True)
    RAW_INVENTORY.write_text(
        json.dumps([asdict(a) for a in assets], indent=2) + "\n", encoding="utf-8")


def main() -> None:
    assets = walk()
    write_inventory(assets)
    by_source: dict[str, int] = {}
    for a in assets:
        by_source[a.source] = by_source.get(a.source, 0) + 1
    print(f"Extracted {len(assets)} assets -> {RAW_INVENTORY}")
    for src, n in sorted(by_source.items()):
        print(f"  {src}: {n}")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_extract.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/arsenal/extract.py amaterasu/arsenal/tests/test_extract.py
git commit -m "feat(arsenal): tool/script parsers + source walker + extract CLI"
```

---

### Task 4: `audit.py` — schema + orphan + coverage

**Files:**
- Create: `amaterasu/arsenal/audit.py`
- Test: `amaterasu/arsenal/tests/test_audit.py`

- [ ] **Step 1: Write the failing tests**

`amaterasu/arsenal/tests/test_audit.py`:
```python
from amaterasu.arsenal.audit import (
    validate_schema, find_orphans, coverage_gaps, load_capabilities,
)


def _cap(**kw):
    base = dict(id="ssrf-hunting", category="web", impact_tier=2,
                members=["a/ssrf", "b/ssrf"], decision="merge",
                vuln_class="ssrf", canonical="a/ssrf", merge_from=["b/ssrf"],
                rationale="x", target="t")
    base.update(kw)
    return base


def test_schema_accepts_valid():
    assert validate_schema([_cap()]) == []


def test_schema_rejects_bad_decision():
    errs = validate_schema([_cap(decision="keep")])
    assert any("decision" in e for e in errs)


def test_schema_rejects_dangling_canonical():
    errs = validate_schema([_cap(canonical="z/none")])
    assert any("canonical" in e for e in errs)


def test_schema_rejects_merge_from_not_in_members():
    errs = validate_schema([_cap(merge_from=["z/none"])])
    assert any("merge_from" in e for e in errs)


def test_schema_drop_allows_null_canonical():
    assert validate_schema([_cap(decision="drop", canonical=None, merge_from=[])]) == []


def test_orphans_detects_unassigned_raw_id():
    caps = [_cap(members=["a/ssrf"])]
    orphans = find_orphans(caps, raw_ids={"a/ssrf", "b/lonely"})
    assert "b/lonely" in orphans


def test_orphans_strips_section_suffix():
    caps = [_cap(members=["a/multi#ssrf"])]
    orphans = find_orphans(caps, raw_ids={"a/multi"})
    assert orphans == []                       # base id counts as covered


def test_coverage_gaps_flags_high_impact_with_no_adopted():
    # only a dropped rce capability -> rce is a gap
    caps = [_cap(id="rce-hunting", vuln_class="rce", decision="drop",
                 canonical=None, merge_from=[])]
    gaps = coverage_gaps(caps)
    assert "rce" in gaps


def test_coverage_gaps_clear_when_adopted():
    caps = [_cap(id="rce-hunting", vuln_class="rce", decision="adopt",
                 canonical="a/ssrf", merge_from=[])]
    assert "rce" not in coverage_gaps(caps)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_audit.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.arsenal.audit'`

- [ ] **Step 3: Write `audit.py`**

```python
"""Validate manifest.yaml: schema, orphans, impact-first coverage."""
from __future__ import annotations

import json
import sys

import yaml

from amaterasu.arsenal.config import (
    HIGH_IMPACT_CLASSES, MANIFEST, RAW_INVENTORY,
)
from amaterasu.arsenal.models import DECISIONS

_REQUIRED = ("id", "decision", "members")


def _base(member: str) -> str:
    """Strip a '#section' suffix from a member reference."""
    return member.split("#", 1)[0]


def validate_schema(caps: list[dict]) -> list[str]:
    errors: list[str] = []
    for cap in caps:
        cid = cap.get("id", "<no-id>")
        for key in _REQUIRED:
            if not cap.get(key):
                errors.append(f"{cid}: missing required field '{key}'")
        decision = cap.get("decision")
        if decision not in DECISIONS:
            errors.append(f"{cid}: bad decision '{decision}'")
        tier = cap.get("impact_tier")
        if tier is not None and tier not in (0, 1, 2, 3):
            errors.append(f"{cid}: impact_tier {tier} not in 0..3")
        members = {_base(m) for m in cap.get("members", [])}
        canonical = cap.get("canonical")
        if decision and decision != "drop":
            if not canonical:
                errors.append(f"{cid}: decision '{decision}' needs a canonical")
            elif _base(canonical) not in members:
                errors.append(f"{cid}: canonical '{canonical}' not in members")
        for mf in cap.get("merge_from") or []:
            if _base(mf) not in members:
                errors.append(f"{cid}: merge_from '{mf}' not in members")
    return errors


def find_orphans(caps: list[dict], raw_ids: set[str]) -> list[str]:
    covered = {_base(m) for cap in caps for m in cap.get("members", [])}
    return sorted(raw_ids - covered)


def coverage_gaps(caps: list[dict]) -> list[str]:
    """High-impact vuln classes with no adopted/merged/rewritten capability."""
    covered: set[str] = set()
    for cap in caps:
        if cap.get("decision") in ("adopt", "merge", "rewrite") and cap.get("vuln_class"):
            covered.add(cap["vuln_class"])
    return sorted(HIGH_IMPACT_CLASSES - covered)


def load_capabilities(path=MANIFEST) -> list[dict]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data.get("capabilities", [])


def _load_raw_ids() -> set[str]:
    if not RAW_INVENTORY.exists():
        return set()
    return {a["id"] for a in json.loads(RAW_INVENTORY.read_text())}


def main(argv: list[str] | None = None) -> int:
    strict = argv is not None and "--strict" in argv
    caps = load_capabilities()
    errors = validate_schema(caps)
    orphans = find_orphans(caps, _load_raw_ids())
    gaps = coverage_gaps(caps)

    print(f"Capabilities: {len(caps)}")
    print(f"Schema errors: {len(errors)}")
    for e in errors:
        print(f"  ERR {e}")
    print(f"Orphan raw assets (in no cluster): {len(orphans)}")
    for o in orphans:
        print(f"  ORPHAN {o}")
    print(f"High-impact coverage gaps: {gaps or 'none'}")

    failed = bool(errors or orphans) or (strict and bool(gaps))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_audit.py -v`
Expected: PASS (9 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/arsenal/audit.py amaterasu/arsenal/tests/test_audit.py
git commit -m "feat(arsenal): manifest audit (schema/orphan/coverage)"
```

---

### Task 5: Live smoke (real extract) + README

**Files:**
- Create: `amaterasu/arsenal/README.md`
- Test: full suite + live extract

- [ ] **Step 1: Run the full arsenal test suite**

Run: `python3 -m pytest amaterasu/arsenal/tests/ -v`
Expected: PASS (all parser/extract/audit tests green, ~19 tests).

- [ ] **Step 2: Live extract over the real workspace tree**

Run: `python3 -m amaterasu.arsenal.extract`
Expected: prints `Extracted N assets -> amaterasu/arsenal/raw_inventory.json` with N ≥ 150, and a per-source breakdown listing claude-bug-bounty, Claude-BugHunter, Claude-Red, bug-reaper-main, data, tooling, scripts. Capture the actual counts.

- [ ] **Step 3: Sanity-check the inventory**

Run: `python3 -c "import json; d=json.load(open('amaterasu/arsenal/raw_inventory.json')); print(len(d)); import collections; print(collections.Counter(a['source'] for a in d)); print(sum(1 for a in d if a['vuln_class']))"`
Expected: total ≥150; all four skill libraries represented; a meaningful number of assets carry an inferred `vuln_class`.

- [ ] **Step 4: Confirm `raw_inventory.json` is gitignored**

Run: `git status --short`
Expected: `amaterasu/arsenal/raw_inventory.json` does NOT appear. If it does, stop and fix `.gitignore`.

- [ ] **Step 5: Write `README.md`**

`amaterasu/arsenal/README.md`:
```markdown
# amaterasu Arsenal — Audit & Manifest (A1)

Curates the workspace's hacking assets (4 skill libraries + tooling + scripts +
data) into one impact-first capability manifest for the amaterasu agent.

## Build the raw inventory

    python3 -m amaterasu.arsenal.extract     # -> amaterasu/arsenal/raw_inventory.json

Walks every source (cbb, bughunter, claude-red, bug-reaper, data, tooling,
scripts), parses each asset's metadata, infers vuln-class via the shared C tag
dictionary. Generated file; gitignored; rebuildable.

## The manifest

`amaterasu/arsenal/manifest.yaml` clusters the raw assets into ~40-60 canonical
capabilities. Each cluster records one decision — `adopt` / `merge` / `rewrite`
/ `drop` — a canonical source pick, an impact tier, and a one-line rationale.
Selection is impact-first: favor firepower (runnable tooling/PoC, CVE-aware,
demonstrable/RCE impact) and agility (specialized, lean). This is the curated
deliverable A2/A3/A4 consume.

## Validate

    python3 -m amaterasu.arsenal.audit          # schema + orphans + coverage gaps
    python3 -m amaterasu.arsenal.audit --strict # also fail on any high-impact gap

Audit checks: every capability is well-formed; every raw asset belongs to a
cluster (no orphans); high-impact vuln classes (rce, ssrf, sqli, auth-bypass,
idor, ssti, deserialization, command-injection) have an adopted source.

Read-only over the source libraries; nothing here modifies them.
```

- [ ] **Step 6: Commit**

```bash
git add amaterasu/arsenal/README.md
git commit -m "docs(arsenal): README for the audit & manifest layer"
```

---

### Task 6: Author `manifest.yaml` (the curated deliverable)

**Files:**
- Create: `amaterasu/arsenal/manifest.yaml`

This task produces the curated manifest. It is **judgment work, not codegen** — `extract.py`/`audit.py` are the tooling; the adopt/merge/rewrite/drop calls are recorded human/AI decisions, validated by `audit` and gated by user review.

> **Executor note (subagent-driven):** the deep-read of ~158 assets across four libraries is naturally parallelizable. Dispatch one reader subagent per library (cbb, bughunter, claude-red, bug-reaper) to summarize each asset's capability, quality, whether it ships runnable tooling/PoC, and its vuln-class/category. Then cluster and decide centrally. Do NOT have subagents write `manifest.yaml` in parallel (merge conflicts) — they return notes; the controller writes the single file.

- [ ] **Step 1: Build the raw inventory**

Run: `python3 -m amaterasu.arsenal.extract`
Confirms `raw_inventory.json` is current before clustering.

- [ ] **Step 2: Gather per-asset capability notes**

For each skill library, read the candidate assets and note, per asset: what
capability it covers, its vuln-class/category, technique depth, whether it ships
runnable tooling/PoC, and freshness. Group assets that cover the same capability
(key on `vuln_class` + `category`, reusing the inferred tags as a starting point).

- [ ] **Step 3: Write `manifest.yaml`**

Create `amaterasu/arsenal/manifest.yaml`. Top-level key `capabilities:` is a list
of clusters. Use this exact shape (one worked example shown; produce ~40-60):

```yaml
# amaterasu arsenal manifest — curated capability decisions (sub-project A1).
# decision: adopt | merge | rewrite | drop. Selection is impact-first
# (firepower + agility). Members list every raw asset in the cluster (provenance).
capabilities:
  - id: ssrf-hunting
    vuln_class: ssrf
    category: web
    impact_tier: 1
    members:
      - bughunter/hunt-ssrf
      - claude-red/ssrf-attacks
      - cbb/web2-vuln-classes
      - bug-reaper/ssrf
    decision: merge
    canonical: bughunter/hunt-ssrf
    merge_from:
      - cbb/web2-vuln-classes
    rationale: "bughunter deepest technique + PoC; fold cbb tooling refs."
    target: amaterasu/arsenal/skills/ssrf-hunting
```

Decision rules to apply:
- **adopt** — one source clearly best → `canonical` only, `merge_from: []`.
- **merge** — `canonical` base + complementary `merge_from` members.
- **rewrite** — capability matters, all sources weak → `canonical: null`, note why.
- **drop** — redundant/theoretical/out-of-target-surface (e.g. claude-red
  wireless/iot/AD for a web bug-bounty focus) → `canonical: null`, `target: null`,
  rationale explains the drop.

Every raw asset id from `raw_inventory.json` must appear in exactly one cluster's
`members` (so `audit` reports zero orphans). Keep each `rationale` to one line.

- [ ] **Step 4: Validate the manifest**

Run: `python3 -m amaterasu.arsenal.audit`
Expected: `Schema errors: 0`, `Orphan raw assets ...: 0`, and `High-impact coverage gaps: none`. Fix the manifest until all three hold. Then optionally run `--strict` and confirm exit code 0:
Run: `python3 -m amaterasu.arsenal.audit --strict; echo "exit=$?"`
Expected: `exit=0`.

- [ ] **Step 5: User review gate**

Present the finished `manifest.yaml` to the user for review/override of any
adopt/merge/rewrite/drop call. Apply requested changes and re-run `audit`.

- [ ] **Step 6: Commit**

```bash
git add amaterasu/arsenal/manifest.yaml
git commit -m "feat(arsenal): curated capability manifest (A1 deliverable)"
```

---

## Final note for the executor

After all tasks: dispatch a final whole-implementation review (focus: parser
correctness across the real source layouts, audit check soundness, and that the
manifest's decisions are impact-first and orphan-free), then use
superpowers:finishing-a-development-branch. `raw_inventory.json` is gitignored
(regenerated by `extract`); `manifest.yaml` is the committed deliverable that
A2 (skills), A3 (tooling), and A4 (agent/flows) will consume.
