# amaterasu Arsenal Skills Materialization (A2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Materialize the manifest's 55 non-drop capabilities into a unified skill corpus under `amaterasu/arsenal/skills/` (canonical-as-skill + deduped merge_from sources) and extend C so `rag_search` indexes and retrieves them alongside writeups + CVEs.

**Architecture:** `materialize.py` reads `manifest.yaml` + `raw_inventory.json`, writes one `SKILL.md` per capability (canonical body + enriched frontmatter) and `sources/<member>.md` for each *distinct* merge_from member (byte-identical bodies deduped). A small C extension adds an `arsenal` corpus source, an `arsenal` frontmatter branch, and honors the manifest's curated `impact_tier`. Pure render/extract/dedup functions are fixture-tested; the C change reuses the existing ingest pipeline.

**Tech Stack:** Python 3.10, `pyyaml` (installed), reuses `amaterasu.arsenal` (A1) + `amaterasu.rag` (C), `pytest`.

**Conventions:**
- All modules start with `from __future__ import annotations`.
- Use `python3` (only python3 on PATH); pytest via `python3 -m pytest`.
- Run from repo root `/home/lucas/projects/bug-bounty`.
- Branch is `amaterasu/arsenal-skills` (has A1 manifest + C). Do NOT create a branch.
- `amaterasu/arsenal/skills/` is a committed generated artifact (reviewable; agent uses it without a rebuild).

---

### Task 1: Pure render / extract / dedup helpers

**Files:**
- Create: `amaterasu/arsenal/materialize.py`
- Test: `amaterasu/arsenal/tests/test_materialize.py`

These are the pure units: body extraction, normalized hashing, and the two
frontmatter renderers. No file I/O.

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/arsenal/tests/test_materialize.py`:

```python
from amaterasu.arsenal.materialize import (
    extract_body, norm_hash, base_id, render_skill, render_source,
)

CAP = {
    "id": "ssrf-hunting", "category": "web", "vuln_class": "ssrf",
    "impact_tier": 1, "decision": "merge", "canonical": "bughunter/hunt-ssrf",
    "members": ["bughunter/hunt-ssrf", "bug-reaper/ssrf"],
    "merge_from": ["bug-reaper/ssrf"],
}


def test_extract_body_strips_frontmatter():
    text = '---\nname: x\ndescription: "d"\n---\n\n## Body\nreal content'
    assert extract_body(text) == "## Body\nreal content"


def test_extract_body_no_frontmatter_returns_text():
    assert extract_body("# Just markdown\nbody") == "# Just markdown\nbody"


def test_norm_hash_ignores_whitespace():
    assert norm_hash("a  b\n\nc") == norm_hash("a b c")


def test_base_id_strips_section_suffix():
    assert base_id("bughunter/hunt-rce#cmd-injection") == "bughunter/hunt-rce"
    assert base_id("bughunter/hunt-ssrf") == "bughunter/hunt-ssrf"


def test_render_skill_frontmatter_and_body():
    out = render_skill(CAP, "SSRF hunting skill desc", "## Crown Jewels\nbody")
    assert out.startswith("---\n")
    assert "name: ssrf-hunting" in out
    assert "capability_id: ssrf-hunting" in out
    assert "doc_id: ssrf-hunting" in out
    assert "impact_tier: 1" in out
    assert "vuln_class: ssrf" in out
    assert "decision: merge" in out
    assert "canonical: bughunter/hunt-ssrf" in out
    assert "tags: [ssrf]" in out
    # every member appears in provenance
    assert "  - bughunter/hunt-ssrf" in out
    assert "  - bug-reaper/ssrf" in out
    # body after frontmatter
    assert out.rstrip().endswith("## Crown Jewels\nbody")


def test_render_skill_null_vuln_class_empty_tags():
    cap = dict(CAP, vuln_class=None, category=None)
    out = render_skill(cap, "d", "body")
    assert "vuln_class: null" in out
    assert "tags: []" in out
    assert "category: null" in out


def test_render_source_provenance_frontmatter():
    out = render_source(CAP, "bug-reaper/ssrf", "## High-Value Targets\nx")
    assert "source_id: bug-reaper/ssrf" in out
    assert "doc_id: ssrf-hunting__bug-reaper-ssrf" in out
    assert "capability_id: ssrf-hunting" in out
    assert "impact_tier: 1" in out
    assert "tags: [ssrf]" in out
    assert out.rstrip().endswith("## High-Value Targets\nx")


def test_render_escapes_quotes_in_description():
    out = render_skill(CAP, 'desc with "quotes" and \\ backslash', "body")
    # description line is valid double-quoted YAML
    import yaml
    fm = yaml.safe_load(out.split("---")[1])
    assert fm["description"] == 'desc with "quotes" and \\ backslash'
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_materialize.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.arsenal.materialize'`

- [ ] **Step 3: Write the helpers in `materialize.py`**

Create `amaterasu/arsenal/materialize.py`:

```python
"""Materialize manifest capabilities into a unified skill corpus."""
from __future__ import annotations

import re

_FM_RE = re.compile(r"^---\n.*?\n---\n(.*)$", re.S)


def extract_body(text: str) -> str:
    """Return the markdown body, stripping a leading YAML frontmatter block."""
    m = _FM_RE.match(text)
    return (m.group(1).lstrip("\n") if m else text).rstrip() + ""


def norm_hash(body: str) -> str:
    """Whitespace-collapsed hash for byte-identical dedup."""
    import hashlib
    norm = " ".join(body.split())
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()


def base_id(member_id: str) -> str:
    """Strip a '#section' suffix from a member reference."""
    return member_id.split("#", 1)[0]


def _q(value: str) -> str:
    """Double-quote a string for YAML, escaping backslashes then quotes."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _safe(member_id: str) -> str:
    return member_id.replace("/", "-").replace("#", "-")


def _tags(vuln_class) -> str:
    return f"[{vuln_class}]" if vuln_class else "[]"


def render_skill(cap: dict, description: str | None, body: str) -> str:
    front = [
        "---",
        f"name: {cap['id']}",
        f"description: {_q(description or '')}",
        f"capability_id: {cap['id']}",
        f"doc_id: {cap['id']}",
        f"category: {cap.get('category') or 'null'}",
        f"vuln_class: {cap.get('vuln_class') or 'null'}",
        f"impact_tier: {cap['impact_tier']}",
        f"decision: {cap['decision']}",
        f"canonical: {cap['canonical']}",
        "sources:",
    ]
    front += [f"  - {m}" for m in cap.get("members", [])]
    front += [f"tags: {_tags(cap.get('vuln_class'))}", "---", ""]
    return "\n".join(front) + body.rstrip() + "\n"


def render_source(cap: dict, member_id: str, body: str) -> str:
    front = [
        "---",
        f"name: {_q(cap['id'] + ' · ' + member_id)}",
        f"capability_id: {cap['id']}",
        f"doc_id: {cap['id']}__{_safe(member_id)}",
        f"source_id: {member_id}",
        f"vuln_class: {cap.get('vuln_class') or 'null'}",
        f"impact_tier: {cap['impact_tier']}",
        f"tags: {_tags(cap.get('vuln_class'))}",
        "---",
        "",
    ]
    return "\n".join(front) + body.rstrip() + "\n"
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_materialize.py -v`
Expected: PASS (8 passed)

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/arsenal/materialize.py amaterasu/arsenal/tests/test_materialize.py
git commit -m "feat(arsenal): pure render/extract/dedup helpers for materialization"
```

---

### Task 2: Materializer (capability → files) + CLI + config

**Files:**
- Modify: `amaterasu/arsenal/config.py` (add `SKILLS_DIR`)
- Modify: `amaterasu/arsenal/materialize.py` (add IO functions + `main`)
- Test: `amaterasu/arsenal/tests/test_materialize.py` (add IO tests)

- [ ] **Step 1: Add `SKILLS_DIR` to `config.py`**

In `amaterasu/arsenal/config.py`, after the `MANIFEST = ...` line, add:

```python
SKILLS_DIR = ARSENAL_DIR / "skills"
```

- [ ] **Step 2: Write the failing IO tests**

Append to `amaterasu/arsenal/tests/test_materialize.py`:

```python
import json

from amaterasu.arsenal.materialize import materialize_capability, materialize_all


def _setup(tmp_path):
    # member source files
    (tmp_path / "hunt-ssrf.md").write_text(
        '---\nname: hunt-ssrf\ndescription: "deep ssrf"\n---\n\n## Body\nSSRF technique.',
        encoding="utf-8")
    (tmp_path / "br-ssrf.md").write_text(
        "# SSRF\n\nHigh-value SSRF targets list.", encoding="utf-8")
    (tmp_path / "dup.md").write_text(
        "## Body\nSSRF technique.", encoding="utf-8")   # body identical to hunt-ssrf
    inventory = {
        "bughunter/hunt-ssrf": {"path": str(tmp_path / "hunt-ssrf.md"),
                                "description": "deep ssrf"},
        "bug-reaper/ssrf": {"path": str(tmp_path / "br-ssrf.md"), "description": None},
        "cbb/ssrf-dup": {"path": str(tmp_path / "dup.md"), "description": None},
    }
    return inventory


def test_materialize_merge_writes_skill_and_distinct_sources(tmp_path):
    inv = _setup(tmp_path)
    cap = {
        "id": "ssrf-hunting", "category": "web", "vuln_class": "ssrf",
        "impact_tier": 1, "decision": "merge", "canonical": "bughunter/hunt-ssrf",
        "members": ["bughunter/hunt-ssrf", "bug-reaper/ssrf", "cbb/ssrf-dup"],
        "merge_from": ["bug-reaper/ssrf", "cbb/ssrf-dup"],
    }
    skills = tmp_path / "skills"
    written, n_sources, deduped = materialize_capability(cap, inv, skills)
    assert written == 1
    skill = (skills / "ssrf-hunting" / "SKILL.md").read_text()
    assert "## Body\nSSRF technique." in skill
    assert "name: ssrf-hunting" in skill
    # bug-reaper/ssrf is distinct -> written; cbb/ssrf-dup body == canonical -> deduped
    assert (skills / "ssrf-hunting" / "sources" / "bug-reaper-ssrf.md").exists()
    assert not (skills / "ssrf-hunting" / "sources" / "cbb-ssrf-dup.md").exists()
    assert n_sources == 1
    assert deduped == 1


def test_materialize_adopt_no_sources_dir(tmp_path):
    inv = _setup(tmp_path)
    cap = {
        "id": "mfa-bypass", "category": "auth", "vuln_class": "auth-bypass",
        "impact_tier": 1, "decision": "adopt", "canonical": "bughunter/hunt-ssrf",
        "members": ["bughunter/hunt-ssrf"], "merge_from": [],
    }
    skills = tmp_path / "skills"
    materialize_capability(cap, inv, skills)
    assert (skills / "mfa-bypass" / "SKILL.md").exists()
    assert not (skills / "mfa-bypass" / "sources").exists()


def test_materialize_all_skips_drop_and_is_idempotent(tmp_path):
    inv = _setup(tmp_path)
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "capabilities:\n"
        "  - {id: a, category: web, vuln_class: ssrf, impact_tier: 1, decision: adopt,"
        " canonical: bughunter/hunt-ssrf, members: [bughunter/hunt-ssrf], merge_from: []}\n"
        "  - {id: z, category: web, vuln_class: null, impact_tier: 3, decision: drop,"
        " canonical: null, members: [bug-reaper/ssrf], merge_from: []}\n",
        encoding="utf-8")
    inv_path = tmp_path / "inv.json"
    inv_path.write_text(json.dumps([
        {"id": k, **v} for k, v in inv.items()]), encoding="utf-8")
    skills = tmp_path / "skills"
    n = materialize_all(manifest, inv_path, skills)
    assert n == 1                                  # drop skipped
    assert (skills / "a" / "SKILL.md").exists()
    assert not (skills / "z").exists()
    # idempotent: re-run produces the same single skill, no crash
    assert materialize_all(manifest, inv_path, skills) == 1
```

- [ ] **Step 3: Add the IO functions + `main` to `materialize.py`**

Append to `amaterasu/arsenal/materialize.py`:

```python
import json
import shutil
from pathlib import Path

from amaterasu.arsenal.config import MANIFEST, RAW_INVENTORY, SKILLS_DIR

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


def _resolve_body(member_id: str, inventory: dict) -> tuple[str | None, dict | None]:
    entry = inventory.get(base_id(member_id))
    if not entry:
        return None, None
    path = Path(entry["path"])
    if not path.exists():
        return None, entry
    return extract_body(path.read_text(encoding="utf-8", errors="replace")), entry


def materialize_capability(cap: dict, inventory: dict, skills_dir: Path) -> tuple[int, int, int]:
    """Write SKILL.md (+ distinct sources/) for one capability.
    Returns (skills_written, sources_written, members_deduped)."""
    if cap.get("decision") == "drop":
        return (0, 0, 0)
    cap_dir = skills_dir / cap["id"]
    if cap_dir.exists():
        shutil.rmtree(cap_dir)          # clean rewrite -> idempotent
    cap_dir.mkdir(parents=True)

    canon_body, canon_entry = _resolve_body(cap["canonical"], inventory)
    description = (canon_entry or {}).get("description")
    (cap_dir / "SKILL.md").write_text(
        render_skill(cap, description, canon_body or ""), encoding="utf-8")

    written, deduped = 0, 0
    seen = {norm_hash(canon_body or "")}
    merge_from = cap.get("merge_from") or []
    if merge_from:
        sdir = cap_dir / "sources"
        sdir.mkdir()
        for mid in merge_from:
            body, _ = _resolve_body(mid, inventory)
            if body is None:
                continue
            h = norm_hash(body)
            if h in seen:
                deduped += 1
                continue
            seen.add(h)
            (sdir / f"{_safe(mid)}.md").write_text(
                render_source(cap, mid, body), encoding="utf-8")
            written += 1
        if written == 0:
            sdir.rmdir()                # no distinct sources -> drop empty dir
    return (1, written, deduped)


def materialize_all(manifest_path: Path = MANIFEST,
                    inventory_path: Path = RAW_INVENTORY,
                    skills_dir: Path = SKILLS_DIR,
                    limit: int | None = None) -> int:
    caps = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))["capabilities"]
    inventory = {a["id"]: a for a in json.loads(inventory_path.read_text())}
    skills_dir.mkdir(parents=True, exist_ok=True)
    n_skills = n_sources = n_dedup = 0
    for cap in caps:
        if cap.get("decision") == "drop":
            continue
        s, src, dd = materialize_capability(cap, inventory, skills_dir)
        n_skills += s
        n_sources += src
        n_dedup += dd
        if limit is not None and n_skills >= limit:
            break
    print(f"Materialized {n_skills} skills, {n_sources} source docs, "
          f"{n_dedup} members deduped -> {skills_dir}")
    return n_skills


def main(argv: list[str] | None = None) -> None:
    import argparse
    p = argparse.ArgumentParser(prog="amaterasu.arsenal.materialize",
                                description="Materialize manifest capabilities into skills.")
    p.add_argument("--limit", type=int, default=None)
    args = p.parse_args(argv)
    materialize_all(limit=args.limit)


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_materialize.py -v`
Expected: PASS (11 passed — 8 from Task 1 + 3 IO tests)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/arsenal/config.py amaterasu/arsenal/materialize.py amaterasu/arsenal/tests/test_materialize.py
git commit -m "feat(arsenal): materializer (capability -> skill files) + CLI"
```

---

### Task 3: Extend C with the `arsenal` corpus source

**Files:**
- Modify: `amaterasu/rag/config.py` (add `ARSENAL_SKILLS`)
- Modify: `amaterasu/rag/ingest.py` (arsenal source, arsenal frontmatter branch, impact_tier honor)
- Test: `amaterasu/rag/tests/test_ingest.py` (add arsenal tests)

- [ ] **Step 1: Add `ARSENAL_SKILLS` to C config**

In `amaterasu/rag/config.py`, after the `WS_POSTS = ...` line, add:

```python
ARSENAL_SKILLS = Path("amaterasu/arsenal/skills")
```

- [ ] **Step 2: Write the failing tests**

Append to `amaterasu/rag/tests/test_ingest.py`:

```python
ARSENAL_DOC = '''---
name: ssrf-hunting
description: "Hunt SSRF to internal metadata and RCE."
capability_id: ssrf-hunting
doc_id: ssrf-hunting
category: web
vuln_class: ssrf
impact_tier: 0
decision: merge
canonical: bughunter/hunt-ssrf
sources:
  - bughunter/hunt-ssrf
tags: [ssrf]
---

## Crown Jewels
Cloud metadata SSRF, gopher-to-Redis RCE.'''


def test_meta_from_arsenal_frontmatter():
    fm, _ = parse_md(ARSENAL_DOC)
    m = meta_from_frontmatter(fm, "arsenal")
    assert m["source"] == "arsenal"
    assert m["doc_id"] == "ssrf-hunting"
    assert m["title"] == "ssrf-hunting"
    assert m["severity"] is None


def test_arsenal_build_chunks_honors_frontmatter_impact_tier():
    fm, body = parse_md(ARSENAL_DOC)
    chunks = build_chunks(fm, body, "arsenal")
    assert chunks
    # impact_tier 0 comes from frontmatter, not re-inferred from the body
    assert all(c.impact_tier == 0 for c in chunks)
    assert chunks[0].source == "arsenal"


def test_bbd_build_chunks_still_infers_tier():
    # a bbd doc has no impact_tier in frontmatter -> tier still inferred (not forced)
    fm, body = parse_md(BBD_DOC)
    chunks = build_chunks(fm, body, "bbd")
    assert chunks[0].impact_tier == 2   # ssrf body, no severity -> inferred tier 2
```

- [ ] **Step 3: Apply the C changes to `ingest.py`**

In `amaterasu/rag/ingest.py`, change the import line:

```python
from amaterasu.rag.config import BBD_POSTS, WS_POSTS
```
to:
```python
from amaterasu.rag.config import ARSENAL_SKILLS, BBD_POSTS, WS_POSTS
```

In `meta_from_frontmatter`, add this branch at the very top of the function (before the `if source == "watchstack":` block):

```python
    if source == "arsenal":
        return {
            "source": "arsenal",
            "doc_id": fm.get("doc_id") or fm.get("capability_id", ""),
            "title": fm.get("name", ""),
            "url": "",
            "severity": None,
            "cvss": None,
            "year": None,
            "impact_vector": None,
        }
```

In `build_chunks`, honor a frontmatter `impact_tier` after computing `tier`:

```python
def build_chunks(fm: dict, body: str, source: str) -> list[Chunk]:
    meta = meta_from_frontmatter(fm, source)
    classes, tier = tag_document(
        meta["title"], body, meta["severity"], meta["cvss"], meta["impact_vector"])
    if fm.get("impact_tier") is not None:
        tier = int(fm["impact_tier"])          # arsenal skills are pre-tiered
    chunks = chunk_document(body, meta)
    for c in chunks:
        c.vuln_class = classes
        c.impact_tier = tier
    return chunks
```

Replace the `_iter_corpus` source tuple to add arsenal (note the `**/*.md` glob
for arsenal so `SKILL.md` and `sources/*.md` are both picked up):

```python
def _iter_corpus(limit: int | None):
    """Yield (path, source) across all corpora."""
    seen = 0
    for posts, source, pattern in (
        (WS_POSTS, "watchstack", "*.md"),
        (BBD_POSTS, "bbd", "*.md"),
        (ARSENAL_SKILLS, "arsenal", "**/*.md"),
    ):
        if not posts.exists():
            continue
        for path in sorted(posts.glob(pattern)):
            yield path, source
            seen += 1
            if limit is not None and seen >= limit:
                return
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/rag/tests/test_ingest.py -v`
Expected: PASS (all existing ingest tests + the 3 new arsenal tests)

- [ ] **Step 5: Run the full C + arsenal suites (no regressions)**

Run: `python3 -m pytest amaterasu/rag/tests/ amaterasu/arsenal/tests/ -q`
Expected: PASS (all green).

- [ ] **Step 6: Commit**

```bash
git add amaterasu/rag/config.py amaterasu/rag/ingest.py amaterasu/rag/tests/test_ingest.py
git commit -m "feat(rag): index amaterasu arsenal skills as a third corpus source"
```

---

### Task 4: Live smoke + README

**Files:**
- Create: `amaterasu/arsenal/SKILLS.md`
- Test: full suites + live materialize/ingest/query

- [ ] **Step 1: Run all arsenal + rag tests**

Run: `python3 -m pytest amaterasu/arsenal/tests/ amaterasu/rag/tests/ -q`
Expected: PASS (all green).

- [ ] **Step 2: Refresh the inventory and materialize the real manifest**

Run:
```bash
python3 -m amaterasu.arsenal.extract
python3 -m amaterasu.arsenal.materialize
```
Expected: extract prints ~232 assets; materialize prints `Materialized 55 skills, N source docs, M members deduped -> amaterasu/arsenal/skills`. Capture the actual counts. (55 = the non-drop capabilities; M should be > 0 because of the cbb↔bughunter identical copies.)

- [ ] **Step 3: Sanity-check the materialized corpus**

Run:
```bash
ls amaterasu/arsenal/skills | wc -l
test -f amaterasu/arsenal/skills/ssrf-hunting/SKILL.md && echo "ssrf-hunting OK"
head -14 amaterasu/arsenal/skills/ssrf-hunting/SKILL.md
```
Expected: 55 skill directories; `ssrf-hunting/SKILL.md` exists with the enriched frontmatter (impact_tier, vuln_class: ssrf, sources list).

- [ ] **Step 4: Live ingest + arsenal-filtered query**

Run:
```bash
python3 -m amaterasu.rag.build reindex
python3 -m amaterasu.rag.build query "blind ssrf to internal metadata" --source arsenal --k 3
```
Expected: `reindex` ingests all three corpora (bbd + watchstack + arsenal); the query returns arsenal skills only (source=arsenal), with `ssrf-hunting` near the top at a low impact_tier. Capture the actual output.

- [ ] **Step 5: Confirm skills are committable and chroma is not staged**

Run: `git status --short amaterasu/arsenal/skills amaterasu/rag/chroma`
Expected: `amaterasu/arsenal/skills/...` files appear (untracked, will be committed); `amaterasu/rag/chroma/` does NOT appear (gitignored from C).

- [ ] **Step 6: Write `amaterasu/arsenal/SKILLS.md`**

Create `amaterasu/arsenal/SKILLS.md`:

```markdown
# amaterasu Arsenal — Materialized Skills (A2)

Turns the A1 capability manifest into a unified, retrieval-ready skill corpus.

## Build

    python3 -m amaterasu.arsenal.extract        # refresh raw_inventory.json (prereq)
    python3 -m amaterasu.arsenal.materialize     # manifest -> amaterasu/arsenal/skills/
    python3 -m amaterasu.rag.build ingest        # index skills into C (alongside writeups+CVEs)

`materialize` writes one `<id>/SKILL.md` per non-drop capability (the canonical
source body + enriched frontmatter) and `<id>/sources/<member>.md` for each
*distinct* merge_from member. Byte-identical bodies are deduped (kept once,
provenance preserved in the `sources:` frontmatter). `drop` capabilities are
skipped. Re-running is idempotent (each capability dir is rewritten cleanly).

## Retrieve

    python3 -m amaterasu.rag.build query "blind ssrf to file read" --source arsenal --k 8

Arsenal skills share C's single Chroma collection, so the default query spans
writeups + CVEs + skills, impact-ranked; `--source arsenal` filters to skills.
Each skill carries the manifest's curated `impact_tier`, so high-impact
capabilities (RCE, enterprise-appliance) rank above low-impact ones.

## Context-safety

Retrieval is chunked + top-k — the agent pulls a handful of snippets per query,
so per-task context stays a fixed small budget regardless of corpus size. Skills
are not auto-loaded; nothing enters context until `rag_search` retrieves it.

The `skills/` corpus is a committed generated artifact (rebuild with
`materialize`). `raw_inventory.json` and `chroma/` stay gitignored.
```

- [ ] **Step 7: Commit (skills corpus + docs)**

```bash
git add amaterasu/arsenal/skills amaterasu/arsenal/SKILLS.md
git commit -m "feat(arsenal): materialized skill corpus + SKILLS.md"
```

---

## Final note for the executor

After all tasks: dispatch a final whole-implementation review (focus: body
extraction across the real source layouts, dedup correctness on the identical
cbb↔bughunter copies, the C arsenal branch + impact_tier honor, and that
`rag_search --source arsenal` actually returns impact-ranked skills), then use
superpowers:finishing-a-development-branch. The `skills/` corpus is committed;
`raw_inventory.json` and `chroma/` remain gitignored.
