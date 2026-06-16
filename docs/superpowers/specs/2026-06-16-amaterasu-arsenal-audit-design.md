# amaterasu — Arsenal Audit & Manifest (sub-project A1)

**Date:** 2026-06-16
**Status:** Design approved, ready for implementation plan
**Project:** amaterasu (umbrella) → sub-project **A: Arsenal** → first slice **A1**

---

## 1. Context

amaterasu fuses every hacking capability in `/home/lucas/projects/bug-bounty`
into one impact-first bug-bounty agent. Build order: **B → B2 → C → A**.

- **B** — bugbountydaily writeup corpus (619 `.md`). DONE.
- **B2** — watchstack CVE/PoC corpus (713 `.md`). DONE.
- **C** — RAG layer (`amaterasu/rag/`): local bge-small + ChromaDB + impact-first
  retrieval, exposed via MCP `rag_search`. DONE.
- **A** — Arsenal: fuse the workspace's hacking assets into one agent. Too large
  for one spec; decomposed into **A1 → A2/A3 → A4**:
  - **A1 (this spec)** — Audit & Manifest: read every source, cluster into
    canonical capabilities, decide adopt/merge/rewrite/drop → machine-readable
    manifest + coverage report. The foundation A2/A3/A4 consume.
  - **A2** — materialize adopted/merged skills into `amaterasu/arsenal/skills/`,
    index into C.
  - **A3** — tool arsenal + scope-safe runner over the executables.
  - **A4** — agent + impact-first flows + smart MCP orchestration
    (Burp/Caido/HackerOne + `rag_search`).

**North star — IMPACT-first / firepower + agility.** A1's selection favors
sources that give the agent firepower (runnable tooling/PoC, CVE-aware, drives
demonstrable/RCE-level impact) and agility (specialized, lean, no bloat). Merge
when sources are complementary; drop redundant or theoretical material. Judgment
is qualitative and impact-first — no rigid scoring weights.

---

## 2. Sources to audit (read-only)

| Source | Content | Form |
|---|---|---|
| `claude-bug-bounty` | 11 skills, 28 commands, 10 agents, 49 tools, MCP (HackerOne/Burp/Caido), web3, standalone engine | code + skills |
| `Claude-BugHunter` | 71 `hunt-*` skills, 14 commands, 681 disclosed-report patterns, `engine/` (agent/recon/osint/scope/skill_map/state), Burp MCP, eval/ | code + skills |
| `Claude-Red` | 58 `SKILL.md` across 13 offensive categories (web, recon, auth, cloud, infra, exploit-dev, AD, wireless, mobile, iot, fuzzing, ai, utility) | skill markdown |
| `bug-reaper-main` | 18 vuln-class refs + 4 platform triage guides | knowledge markdown |
| `.cursor/skills` | bug-reaper, ctf-web, multi-agent-hunting, recon-memory | cursor skills |
| `tooling/` | XSStrike, BugBountyToolkit, browser-use, agent-browser, bugbounty-docker | executables |
| `scripts/` | cluster_hunt, multi_agent_dispatch, recon_pipeline, wide_scope_recon, subdomain_monitor, learn_app, scope_parser | executables |
| `data/` | methodology (injection/recon/cloud/logic), report+program templates, cvss-by-vuln, platform/triage docs, enterprises.json | knowledge + data |

~158 skills total plus tools/scripts/data. Heavy overlap across the four skill
libraries — dedup is the core problem A1 solves.

**Read-only:** A1 never edits the source libraries.

---

## 3. Deliverables

A1 ships buildable, testable software plus a curated data artifact, all under
`amaterasu/arsenal/`:

1. **`extract.py`** — walks all sources, parses each asset's metadata, emits
   `raw_inventory.json` (one entry per discovered asset).
2. **`manifest.yaml`** — the curated deliverable: ~40-60 capability clusters,
   each with members, decision, canonical pick, impact tier, rationale.
   AI-judged via selective deep-read; user reviews/overrides.
3. **`audit.py`** — validator + coverage report over `manifest.yaml`
   (schema, orphans, impact-first coverage gaps).

Flow: `extract` (auto, all assets) → cluster → selective deep-read of candidates
→ record decisions in `manifest.yaml` → `audit` (validate + coverage) → user
review gate.

---

## 4. Project skeleton

```
amaterasu/
└── arsenal/
    ├── __init__.py
    ├── config.py            # SOURCES table (path, kind, parser), ARSENAL_DIR, paths
    ├── models.py            # RawAsset + Capability dataclasses + enums
    ├── extract.py           # per-source parsers -> raw_inventory.json
    ├── audit.py             # schema + orphan + coverage checks over manifest.yaml
    ├── raw_inventory.json   # generated (gitignored)
    ├── manifest.yaml        # curated, hand-reviewed (committed)
    └── tests/
        ├── fixtures/        # one sample asset per source layout
        ├── test_extract.py
        └── test_audit.py
```

`extract.py` and `audit.py` are the testable units. `manifest.yaml` is data,
authored during implementation and gated by user review.

---

## 5. Data model

### `RawAsset` (one per discovered asset → `raw_inventory.json`)

```json
{
  "id": "bughunter/hunt-ssrf",
  "source": "Claude-BugHunter",
  "path": "Claude-BugHunter/skills/hunt-ssrf/SKILL.md",
  "name": "hunt-ssrf",
  "description": "string from frontmatter / first paragraph, or null",
  "vuln_class": "ssrf",          // inferred via amaterasu.rag.tag dictionary; null if none
  "category": "web",             // web|recon|auth|cloud|infra|exploit-dev|mobile|wireless|iot|fuzzing|ai|osint|reporting|utility|other
  "has_code": true,              // ships .py/.sh alongside
  "has_tooling": false,          // references runnable tools/commands
  "kind": "skill"                // skill|tool|command|agent|reference|methodology|template|data
}
```

`id` is `<source-short>/<name>`, stable and unique. All fields degrade to
null/false on absence; a parser never crashes on a malformed asset.

### `Capability` (one per cluster → `manifest.yaml`)

```yaml
capabilities:
  - id: ssrf-hunting              # kebab canonical capability name
    vuln_class: ssrf              # or null for non-vuln capabilities
    category: web
    impact_tier: 1                # reuse C tiers: RCE=0, CRITICAL=1, HIGH/class=2, else 3
    members:                      # provenance: every raw id in this cluster
      - bughunter/hunt-ssrf
      - claude-red/web-ssrf
      - cbb/web2-vuln-classes
      - bug-reaper/ssrf
    decision: merge               # adopt | merge | rewrite | drop
    canonical: bughunter/hunt-ssrf   # the chosen base (null if drop)
    merge_from:                   # complementary bits to fold in (merge only)
      - cbb/web2-vuln-classes
    rationale: "bughunter deepest technique + PoC; fold cbb tooling refs."
    target: amaterasu/arsenal/skills/ssrf-hunting   # where A2 will materialize
```

**Decision semantics:**
- **adopt** — one source clearly best; take as-is. `canonical` set, `merge_from` empty.
- **merge** — `canonical` base + complementary `merge_from` members folded in.
- **rewrite** — capability matters but all sources weak/scattered; flag for fresh
  authoring in A2. `canonical` may be null.
- **drop** — redundant, theoretical, or out-of-target-surface; recorded with
  rationale, not materialized. `target` null.

---

## 6. Clustering

Key on `vuln_class` + `category` so cross-source assets covering the same
capability land in one cluster. `vuln_class` reuses the **C vuln-class dictionary**
(`amaterasu.rag.tag.VULN_CLASSES`) so tags stay consistent across amaterasu.
Non-vuln assets (recon, osint, methodology, reporting templates, MCP flows)
cluster by `category`. Expected ~40-60 clusters from ~158 assets.

Clustering is a deliberate authoring step during implementation (assisted by the
auto-extracted `vuln_class`/`category` tags), not a fully automatic algorithm —
the human/AI judgment of which assets truly cover the same capability is the
point.

---

## 7. Selection criteria (impact-first, qualitative)

Per cluster, judge candidates on (no fixed weights; impact + firepower lead):

- **Impact focus** — drives demonstrable / RCE-level findings vs theory.
- **Firepower** — ships runnable tooling / PoC / commands vs prose-only.
- **Technique depth & actionability** — concrete steps a hunter can execute.
- **CVE / freshness awareness** — current, exploit-aware.
- **Scope-safety discipline** — stays in scope, evidence-based.
- **Agility** — specialized and lean; avoid bloated/duplicative material.

Winner = best overall for an agile, high-firepower agent; **merge** when two
sources lead on different criteria (e.g. one has depth, another has tooling);
**drop** redundant or theoretical entries.

---

## 8. `extract.py` — per-source parsers

Each source has its own layout; one parser per layout, registered in
`config.SOURCES`:

- **cbb / bughunter skills** — `SKILL.md` YAML frontmatter (`name`, `description`).
- **claude-red** — `Skills/<category>/<name>/SKILL.md`; category from path.
- **bug-reaper** — `references/vulnerabilities/*.md`, `references/platforms/*.md`
  (no frontmatter → parse first `# H1` + first paragraph).
- **commands / agents** — cbb/bughunter `commands/*.md`, `agents/*.md` →
  `kind: command|agent`.
- **tooling / scripts** — directory/file presence + README → `kind: tool`,
  `has_code: true`.
- **data** — `methodology|templates|docs` → `kind: methodology|template|reference`.

`vuln_class` inferred by reusing `amaterasu.rag.tag` over name + description.
Parsers degrade gracefully (missing field → null, never crash). Output:
`raw_inventory.json`, sorted by id, stable.

---

## 9. `audit.py` — validation + coverage

Three checks over `manifest.yaml` (+ `raw_inventory.json`):

1. **Schema** — each capability has required fields; `decision` is one of the
   four; `canonical`/`merge_from` reference real member ids; `impact_tier ∈ 0..3`.
2. **Orphans** — every `raw_inventory` id appears in exactly one cluster's
   `members` (no asset silently lost; report any unassigned).
3. **Coverage** — table by `vuln_class × impact_tier`: count adopted/merged
   capabilities; flag high-impact classes (rce, ssrf, sqli, auth-bypass, idor,
   ssti, deserialization) with no adopted source as **GAPS**. Impact-first lens.

`audit.py` prints a human-readable report and exits non-zero if schema or orphan
checks fail (coverage gaps warn, don't fail).

---

## 10. Testing (TDD)

- **`test_extract`** — each source parser against a fixture file → correct
  fields; missing-frontmatter degrades to null (no crash); `vuln_class` inference;
  stable id generation; `kind` assignment.
- **`test_audit`** — schema rejects bad `decision` and dangling `canonical`/
  `merge_from` refs; orphan detection (raw id absent from all clusters);
  coverage gap flagging for a high-impact class with no adopted source.
- **One live smoke** — run `extract` on the real tree → `raw_inventory.json`
  has ≥150 entries spanning all four skill libraries + tooling + scripts + data.

---

## 11. CLI

```bash
python3 -m amaterasu.arsenal.extract            # build raw_inventory.json
python3 -m amaterasu.arsenal.audit              # validate + coverage report
python3 -m amaterasu.arsenal.audit --strict     # exit non-zero on any gap too
```

(`manifest.yaml` is authored/edited by hand + AI during implementation, then
reviewed by the user — there is no `manifest`-generating command; clustering and
decisions are judgment, not codegen.)

---

## 12. Non-goals (YAGNI)

- No materializing skills (A2), wrapping tools (A3), or building flows/agent (A4).
- No embeddings in A1 (C already does retrieval; A2 may index the materialized
  skills into C).
- No edits to source libraries — strictly read-only.
- No automatic decision-making by code — `extract`/`audit` are deterministic
  tooling; the adopt/merge/rewrite/drop calls are recorded human/AI judgment.

---

## 13. Open considerations

- **Provenance granularity:** a source skill covering several vuln classes (e.g.
  cbb `web2-vuln-classes`) may appear as a `member` of multiple clusters with a
  `#section` suffix in its id reference. `audit` orphan-check treats the base raw
  id as covered if it appears in ≥1 cluster.
- **Category taxonomy drift:** claude-red categories (wireless/iot/AD) may be
  out-of-target-surface for web/bug-bounty focus → likely `drop`, recorded with
  rationale so the decision is auditable, not silent.
- **manifest.yaml size:** ~40-60 clusters is reviewable in one sitting; keep
  rationales to one line each so the user-review gate stays tractable.
- **Reuse C's tag dictionary:** importing `amaterasu.rag.tag.VULN_CLASSES`
  couples A1 to C, which is intended — one vuln-class vocabulary across amaterasu.
