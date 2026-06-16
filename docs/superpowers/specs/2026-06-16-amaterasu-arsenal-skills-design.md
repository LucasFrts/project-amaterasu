# amaterasu — Arsenal Skills Materialization (sub-project A2)

**Date:** 2026-06-16
**Status:** Design approved, ready for implementation plan
**Project:** amaterasu (umbrella) → sub-project **A: Arsenal** → slice **A2**

---

## 1. Context

amaterasu fuses every hacking capability in the workspace into one impact-first
bug-bounty agent. Build order: **B → B2 → C → A**, with A decomposed
**A1 → A2/A3 → A4**.

- **B / B2** — bugbountydaily + watchstack corpora. DONE.
- **C** — RAG layer (`amaterasu/rag/`): local bge-small + ChromaDB + impact-first
  retrieval via MCP `rag_search`. DONE.
- **A1** — Arsenal audit & manifest (`amaterasu/arsenal/manifest.yaml`): 61
  capability clusters over 232 assets; 55 non-drop (44 merge + 11 adopt), 6 drop.
  DONE.
- **A2 (this spec)** — materialize the 55 non-drop capabilities into a unified,
  retrievable skill corpus under `amaterasu/arsenal/skills/`, and index it into C
  so `rag_search` spans writeups + CVEs + arsenal skills.
- **A3** — tool arsenal + scope-safe runner. **A4** — agent + impact-first flows
  + smart MCP orchestration (consumes A2's skills via `rag_search`).

**North star — IMPACT-first + agility (lean, no context bloat).** A2 keeps each
skill lean (canonical content, not concatenated bloat) and relies on C's chunked
top-k retrieval so per-task context stays a small fixed budget regardless of
corpus size.

---

## 2. Core decisions (locked in brainstorming)

| Decision | Choice | Rationale |
|---|---|---|
| Merge strategy | **canonical-as-skill + RAG co-index** | Skill file = the canonical member (enriched frontmatter); `merge_from` members are co-indexed into C, surfaced on demand by `rag_search`. Deterministic, lean, lossless, leverages C. |
| C integration | **extend C: 3rd source, one collection** | Arsenal skills join the same Chroma collection as writeups+CVEs; one `rag_search` spans all knowledge. Small, focused C change. |
| Dedup | **skip byte-identical member content** | Manifest has identical cbb↔bughunter copies; index distinct content once, keep full provenance in frontmatter. Keeps the index tight + retrieval clean. |

**Context-safety (explicit goal).** Retrieval is chunked + top-k (`k` snippets,
~384 words each), so context grows by a fixed small budget independent of corpus
size. Skills are not auto-loaded — nothing enters context until `rag_search`
pulls a relevant snippet. (Live Claude-Code-skill auto-load, which does cost
context, is an A4 concern and out of scope here.)

---

## 3. Input

- `amaterasu/arsenal/manifest.yaml` — 61 capabilities. A2 processes the 55 with
  `decision ∈ {adopt, merge}` (skips the 6 `drop`). 0 `rewrite` exist, so no
  fresh-authoring path is needed.
- `amaterasu/arsenal/raw_inventory.json` — maps each member `id` → its source
  file `path` (used to locate member bodies). Regenerate via
  `python3 -m amaterasu.arsenal.extract` before materializing.

Each capability provides: `id`, `category`, `vuln_class`, `impact_tier`,
`decision`, `canonical`, `merge_from`, `members`, `target`.

---

## 4. Output layout

```
amaterasu/arsenal/skills/
  ssrf-hunting/                 # a merge capability
    SKILL.md                    # canonical body + enriched frontmatter
    sources/
      bug-reaper-ssrf.md        # each DISTINCT merge_from member + provenance
  mfa-bypass/                   # an adopt capability
    SKILL.md                    # canonical only, no sources/
```

`target` in the manifest already points at `amaterasu/arsenal/skills/<id>`.

---

## 5. Project skeleton

```
amaterasu/
├── arsenal/
│   ├── materialize.py        # manifest+inventory -> skill files (CLI: python -m ...materialize)
│   ├── skills/               # generated skill corpus (committed)
│   └── tests/
│       ├── fixtures/         # tiny fake manifest + inventory + member files
│       └── test_materialize.py
└── rag/
    ├── config.py             # + ARSENAL_SKILLS path
    └── ingest.py             # + arsenal source, arsenal frontmatter branch, impact_tier honor
```

`materialize.py`'s body-extraction + dedup logic is pure and fixture-tested.

---

## 6. `SKILL.md` frontmatter (materialized skill)

```yaml
---
name: ssrf-hunting              # capability id (kebab) — agent-facing skill name
description: "<canonical member's description, preserved>"
capability_id: ssrf-hunting
category: web
vuln_class: ssrf                # or null
impact_tier: 1                  # authoritative, from manifest (NOT re-inferred)
decision: merge                 # adopt | merge
canonical: bughunter/hunt-ssrf
sources:                        # full provenance — every member incl. deduped
  - bughunter/hunt-ssrf
  - bug-reaper/ssrf
tags: [ssrf]                    # for C retrieval/filtering (reuses C vuln-class vocab)
---
<canonical body, verbatim, original leading YAML frontmatter stripped>
```

`tags` derives from `vuln_class` (single-element list, or `[]` when null), keeping
the arsenal vocabulary consistent with C's `amaterasu.rag.tag.VULN_CLASSES`.

**`sources/<member>.md` frontmatter** (thin provenance, so C indexes the member
under the same capability + impact tier):

```yaml
---
name: "<capability_id> · <member-id>"
capability_id: ssrf-hunting
source_id: bug-reaper/ssrf
vuln_class: ssrf
impact_tier: 1
tags: [ssrf]
---
<member body, original frontmatter stripped>
```

Member filename: `<member-id with '/' -> '-'>.md` (e.g. `bug-reaper-ssrf.md`),
unique within the capability's `sources/`.

---

## 7. `materialize.py` — behavior

For each non-drop capability:

1. **Resolve paths** — look up `canonical` and each `merge_from` id in
   `raw_inventory.json` to get the on-disk source file.
2. **Extract body** — read the source file; strip a leading `---\n...\n---\n`
   YAML frontmatter block if present; keep the markdown body.
3. **Write `SKILL.md`** — enriched frontmatter (§6) + canonical body.
4. **Write `sources/`** (merge only) — for each `merge_from` member, write
   `sources/<member>.md` with provenance frontmatter + body — UNLESS dedup skips
   it.
5. **Dedup** — normalize each candidate body (collapse whitespace) and hash;
   skip writing if the hash matches the canonical body or an already-written
   source in the same capability. Skipped members remain in the `SKILL.md`
   `sources:` list (provenance preserved); their content is written once.
6. **Idempotent** — re-running overwrites the capability's directory cleanly
   (clear + rewrite), so `materialize` is safe to re-run after a manifest edit.

`drop` capabilities are skipped entirely. CLI: `python3 -m
amaterasu.arsenal.materialize [--limit N]`; prints counts (skills written,
sources written, members deduped).

---

## 8. C extension (small, surgical)

1. **`config.py`** — add `ARSENAL_SKILLS = Path("amaterasu/arsenal/skills")`.
2. **`ingest.py` `_iter_corpus`** — add `(ARSENAL_SKILLS, "arsenal")` to the
   source tuple, globbing `**/*.md` so both `SKILL.md` and `sources/*.md` are
   picked up.
3. **`ingest.py` `meta_from_frontmatter`** — add an `arsenal` branch:
   `doc_id` = frontmatter `capability_id` (+ a path-derived suffix so `sources/`
   members get distinct ids), `title` = `name`, `url` = null,
   `vuln_class` = frontmatter `vuln_class`, `severity/cvss/year` = null,
   `impact_vector` = null.
4. **`ingest.py` `build_chunks`** — when the frontmatter carries an
   `impact_tier`, honor it (arsenal skills are pre-tiered by the manifest)
   instead of re-inferring via `tag_document`; bbd/watchstack keep inferring.
   One small conditional, default path unchanged.

Result: one Chroma collection; `rag_search(source="arsenal")` filters to skills;
default search spans all three corpora, impact-ranked. No new collection, no
second query path.

---

## 9. Testing (TDD)

- **`test_materialize`** (arsenal):
  - body extraction strips a leading YAML frontmatter block, preserves body;
  - `adopt` capability → `SKILL.md` only, no `sources/`;
  - `merge` capability → `SKILL.md` + one `sources/<member>.md` per distinct member;
  - dedup: a byte-identical `merge_from` member is NOT written to `sources/` but
    still appears in the `SKILL.md` `sources:` list;
  - enriched frontmatter fields (`impact_tier`, `vuln_class`, `tags`, `sources`,
    `canonical`, `decision`) are correct;
  - `drop` capability is skipped.
  Fixtures: a tiny fake `manifest.yaml` + `raw_inventory.json` + 2-3 member files
  under `tmp_path`.
- **`test_ingest_arsenal`** (rag): an arsenal `SKILL.md` fixture ingests with
  `source="arsenal"`, honors the frontmatter `impact_tier` (not re-inferred), and
  is retrievable with a `source="arsenal"` filter (injected fake embedder/store).
- **One live smoke**: `materialize` over the real manifest → ~55 `SKILL.md` +
  deduped `sources/`; `python3 -m amaterasu.rag.build ingest`;
  `python3 -m amaterasu.rag.build query "blind ssrf to file read" --source arsenal`
  returns the `ssrf-hunting` skill near the top.

---

## 10. CLI

```bash
python3 -m amaterasu.arsenal.extract                 # refresh raw_inventory.json (prereq)
python3 -m amaterasu.arsenal.materialize             # manifest -> amaterasu/arsenal/skills/
python3 -m amaterasu.rag.build ingest                # now also indexes arsenal skills
python3 -m amaterasu.rag.build query "<q>" --source arsenal   # retrieve skills only
```

---

## 11. Non-goals (YAGNI)

- No LLM synthesis of skills (canonical-as-skill chosen).
- No live Claude-Code-skill registration / auto-load (A4; that path costs context
  and needs selectivity).
- No tool wrapping or scope-safe runner (A3).
- No edits to source libraries — read-only; content is copied out.
- No new Chroma collection or second query path.
- No `rewrite` handling (manifest has none).

---

## 12. Open considerations

- **Committing generated skills.** `amaterasu/arsenal/skills/` is a generated
  artifact but is committed (unlike the gitignored `raw_inventory.json` /
  `chroma/`) so the skill corpus is reviewable and the agent has it without a
  rebuild. Re-running `materialize` after a manifest edit refreshes it.
- **Near-identical vs byte-identical dedup.** A2 dedups on exact normalized-body
  hash (deterministic, safe). Fuzzy near-duplicate merging is explicitly out of
  scope — the manifest already separated true duplicates (members) from
  complementary content (`merge_from`).
- **doc_id uniqueness for `sources/`.** Multiple capabilities could reference the
  same source id; the arsenal `doc_id` includes a path-derived suffix so each
  materialized file is a distinct Chroma id (no upsert collisions).
- **impact_tier authority.** Arsenal skills carry the manifest's curated tier;
  honoring it (not re-inferring) is what makes `rag_search` rank a tier-0
  enterprise-RCE skill above a tier-3 open-redirect skill correctly.
