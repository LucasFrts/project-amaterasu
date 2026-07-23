# Spec A — Playbook & Flow Enrichment (amaterasu internal)

**Date:** 2026-07-18
**Status:** Design — approved for planning
**Sibling spec:** `2026-07-18-claude-interactive-hunt-skills-design.md` (Spec B)

## Goal

Fold 6 methodology/infra source skills from `recon-skills/` into amaterasu's
reference corpus, align the pipeline flow with their methodology, and promote the
genuinely-new vuln classes into deterministic routing — so the tool's playbook and
flow match the richer external methodology.

## Scope boundary

**A owns every amaterasu-internal change** (skill content under `arsenal/skills/`,
pipeline code under `agent/`, RAG index, tests). The sibling Spec B owns everything
under `~/.claude/skills/`. Where a new vuln class exists as both a standalone Claude
skill (B) and a promoted pipeline class (A), the `~/.claude/skills` file is B's and
the `arsenal/skills` file + routing is A's.

## Source skills (from `/home/lucas/projects/bug-bounty/recon-skills/`)

| Source | amaterasu target | Treatment |
|---|---|---|
| `meta/recon-playbook` | existing `recon-playbook` | refresh/merge |
| `meta/pentest-playbook` | existing `pentest-playbook` | refresh/merge + flow |
| `meta/sector-recon-methodology` | new `sector-recon-methodology` (or merge into `sector-intel-reference`) | add |
| `meta/cross-wave-delta-analysis` | existing `cross-wave-delta-analysis` | refresh/merge |
| `meta/attack-patterns-reference` | existing `attack-patterns-reference` | refresh/merge |
| `infra/docker-privesc` | new `docker-privesc` | add (escalation reference) |

Plus new-class promotion sourced from Spec B content: `jwt-attack` → class `jwt`;
`hunt-laravel`/`hunt-nodejs`/`hunt-nextjs`/`hunt-springboot` → dedicated framework
classes (replacing the generic `framework-specific-hunting` fold).

## Architecture — how amaterasu routes skills (established facts)

- **Source of truth:** `agent/vuln_catalog.py:CATALOG` maps each vuln_class → skill
  dir + applicability tier + base confidence. "Adding a class is a one-line edit."
- **Emit rules:** `agent/endpoint_matrix.py:EMITTED_CLASSES` + `TRIAGE_TECH_RULES`
  emit a class on: always-on / tech-conditional (fingerprint token) /
  endpoint-conditional (path/param/method) / kb-proposed.
- **Skill injection:** `agent/personas.py` — `skill_dir_for(vuln_class)` maps class →
  skill dir (via `_SKILL_ALIASES` where dir≠class); `_REFERENCE_ONLY` skills are
  exempt from auto-inject and pulled on demand via `rag_search`;
  `auto_inject_skills()` = all skill dirs − `_REFERENCE_ONLY`.
- **Fingerprint tokens:** `agent/fingerprint.py:_CLIENT_FRAMEWORKS` detects
  `next.js`/`nuxt`/react/etc. Server frameworks (laravel, springboot) are **not
  detected yet** — new detection needed for their tech-conditional emit rules.
- **Assembly:** `plugin/assemble.py` copies `arsenal/skills/*` → `skills/`.
- **Skill frontmatter:** `capability_id`, `doc_id`, `category`, `vuln_class`,
  `impact_tier`, `decision`, `canonical`, `sources`, `tags`.

## Components

### A1 — Reference-playbook refresh
For each of the 5 meta playbooks: diff amaterasu's existing skill body against the
`recon-skills` source; merge the missing empirical content (threading limits + block
rates, UA-rotation tables, rate-limit evasion, severity scoring, pivot decision
points, 3-attempt rule, lateral-discovery checklist) into the amaterasu skill,
**preserving amaterasu frontmatter and `sources:` provenance** (append the recon-skills
path to `sources`). Add `sector-recon-methodology` and `docker-privesc` as new
reference skills. `docker-privesc` links from `rce-injection` and `cloud-attack` as a
post-RCE escalation chain (contextual "see also", per Spec B's cross-ref rule). All 6
stay `_REFERENCE_ONLY`.

**Data flow:** refreshed skills → `rag ingest` → retrievable by strategist/hunter via
`rag_search`.

### A2 — Flow alignment (pipeline code)
Wire the pentest-playbook methodology into actual pipeline behavior, deterministic
where possible:
- **3-attempt rule** — a bounded-attempt gate: after N failed attempts on one lead
  with no new surface, stop retrying and pivot (before spending a senior consult).
  Lives in `agent/pivots.py` / consult gating.
- **Lateral-pivot triggers** — when a lead stalls, emit ranked pivot moves (switch
  vector, lateral discovery checklist) via `strategist.py` / `strategist_effects.py`.

Keep it deterministic (code, not new LLM phases) per amaterasu's design philosophy.
No new auto-LLM phase.

### A3 — New-class promotion
For `jwt` + dedicated `laravel`/`nodejs`/`nextjs`/`springboot`:
1. `arsenal/skills/<name>/SKILL.md` with full amaterasu frontmatter (`vuln_class`,
   `impact_tier`, `sources` = the recon-skills path).
2. One line in `vuln_catalog.CATALOG` (class → skill, tier, confidence).
3. Tech-conditional emit rule in `endpoint_matrix`/`TRIAGE_TECH_RULES` keyed on the
   fingerprint token.
4. Fingerprint detection tokens for server frameworks (laravel, springboot) in
   `fingerprint.py`; jwt detection (JWT-shaped tokens in cookies/Authorization).
5. `personas._SKILL_ALIASES` entry where dir name ≠ class token.
6. Retire/redirect the generic `framework-specific-hunting` (keep as
   `_REFERENCE_ONLY` umbrella or alias the frameworks to it as fallback).

### A4 — RAG re-ingest + tests
- `rag ingest` after content changes.
- TDD: assert each new class emits on its fingerprint token; each new skill dir is in
  `auto_inject_skills()` and `skill_dir_for()` resolves it; refreshed playbooks are
  rag-retrievable; the 3-attempt gate stops after N; pivot triggers fire on stall.

## Testing strategy
- Unit: `agent/tests/test_vuln_catalog.py`, `test_endpoint_matrix.py`,
  `test_personas.py`, `test_fingerprint.py`, `test_pivots.py`, `test_strategist*.py`.
- Wiring: extend the mock-tier eval gate (`eval/tests`) to assert the new classes are
  reachable and the refreshed playbooks load.
- Full suite green: `python3 -m pytest {agent,arsenal,rag,plugin}/tests`.

## Non-goals
- No paid Tier-B eval run in this spec (separate, out of band).
- No new LLM phases. No `~/.claude/skills` changes (that's Spec B).

## Open questions (resolve in planning)
- Does `sector-recon-methodology` merge into existing `sector-intel-reference` or
  stand alone? (Lean: stand alone; sector-intel-reference is a data reference,
  methodology is procedural.)
- `framework-specific-hunting` retire vs keep-as-fallback. (Lean: keep as
  `_REFERENCE_ONLY` umbrella; dedicated classes take precedence on fingerprint match.)
