# Spec 5 (detailed) — Skill Injection Fix + Enrichment

**Date:** 2026-07-14
**Status:** Approved for planning
**Parent design:** `2026-07-14-vuln-class-breadth-design.md`
**Depends on:** Spec 4 (dedicated per-class agents) for the *affordable-full-injection*
path — but 5-inject's section-aware loader works independently of Spec 4.
**Out of scope:** the matching-rule enrichment itself (Spec 2), the breadth quota
(Spec 3), the concurrency mechanism (Spec 4). This spec makes skills *reach the
agent correctly* and be *worth reaching*.

---

## 1. Goal

Two things, in order:
1. **Fix injection** — make the right skill reach the agent in full, and make every
   auto-inject skill actually reachable. Today 76% of skills are truncated and 52%
   are decorative (never injected).
2. **Enrich content** — bring amaterasu's thin skills up to the depth of the
   sibling `recon-skills/redteam` corpus, and harvest the reusable structural
   sections into the rules / validate / strategist layers.

The unlocking idea (parent design §3): the end-state hunt is **dedicated agents,
one per vuln-class** (Spec 4). A dedicated agent needs only its ONE skill — so that
skill can be injected complete. The injection fix is designed around that.

## 2. Current state — audit findings (2026-07-14)

Injection path: `personas.build_context(role, vuln_class)` → `personas.load_skill`
(returns `_strip_frontmatter(text)[:SKILL_BUDGET_CHARS]`) → prepended in
`dispatch.run_agent`.

- **Decorative: 35/67 (52%).** Only hunt/auth_hunt (via `skill_dir_for(vuln_class)`)
  + fixed-role skills (`_ROLE_SKILL`) inject. Orphan classes with no emitting rule
  → dead skills: `race-condition, websocket-hunting, ldap-injection,
  parameter-pollution, subdomain-takeover, account-takeover, cors-misconfig`, etc.
- **Truncated: 51/67 (76%).** `SKILL_BUDGET_CHARS = 6000` head-cut. web-vuln-reference
  loses 92%, rce-injection 80%, xss-hunting 79%. Depth (payloads/chains/gates, which
  live after the intro) never reaches the agent.
- Some decorative skills are *legitimately* rag-only references (methodology-mindset,
  google-dorks-catalog, sector-intel-reference, platform-knowledge, evidence-hygiene,
  scope-management) — they should NOT auto-inject.

## 3. Pillar 5-inject — reachability + depth

### 3.1 Skill categorization (data)

Add a `kind` to each skill: `auto-inject` (a class/role dispatches it) or
`rag-reference` (pulled on demand only). Source of truth = a field in the skill's
SKILL.md frontmatter (`inject: auto|reference`), read by `personas`. Default when
absent: `auto` for any skill `skill_dir_for` can resolve from a catalog class,
`reference` otherwise.

### 3.2 Reachability test (fail-closed)

A unit test asserts: **every `auto-inject` skill is emittable by ≥1 rule** — i.e.
some catalog class (Spec 2 `vuln_catalog.CATALOG`) or `TRIAGE_TECH_RULES` /
`endpoint_matrix` rule maps to it via `skill_dir_for`. A skill that is `auto-inject`
but unreachable fails CI (either give it a rule or mark it `reference`). This is the
structural guarantee that no auto-inject skill silently goes decorative.

Orphan classes to wire (add minimal emitting rules or fingerprint signals so their
skills stop being decorative): `race-condition` (state-changing money/limit
endpoints), `websocket-hunting` (`ws://`/`wss://`/`socket.io` in fingerprint),
`ldap-injection` (login/search params on LDAP-backed stacks), `parameter-pollution`
(any endpoint with ≥2 same-name params / array params), `subdomain-takeover`
(dangling-CNAME recon signal), `account-takeover` (password-reset/email-change
paths), `cors-misconfig` (already always-on via Spec 2).

### 3.3 Depth: section-aware injection

Replace the head-cut with a section-aware loader. Parse SKILL.md into `## `/`### `
sections; emit sections by a priority order until the budget, dropping intro/prose:

```
# Updated 2026-07-15 to the ACTUAL canonical headings in arsenal/skills (verified):
PRIORITY = ["Attack Surface Signals", "Payload & Detection Patterns",
            "Step-by-Step Hunting Methodology", "Gate 0 Validation",
            "OOB-Or-It-Didn't-Happen Gate", "Bypass Techniques",
            "Chains & Compositions", "Common Root Causes",
            "Crown Jewel Targets", "Real Impact Examples"]
```
Matching is case-insensitive substring on the heading text (so "Gate 0 Validation"
and "Chains & Compositions (Senior Hunting)" both match). Thin skills that do NOT use
these headings (request-smuggling `## 17. ...`, account-takeover `### Path N`) yield no
priority sections → the loader falls back to the head-cut (graceful degradation, tested).

- For a **dedicated per-class agent** (Spec 4): a larger per-agent budget
  (`SKILL_BUDGET_CHARS_DEDICATED`, e.g. 16–20k) — one skill, no competition — so it
  gets nearly the whole skill, prioritized.
- For a **generic/multi-class prompt** (pre-Spec-4 fallback): the current ~6000
  budget, but now spent on the actionable sections, not the intro.

This is deterministic and needs no LLM. It degrades gracefully for skills lacking
the canonical headings (falls back to head-cut).

## 4. Pillar 5-content — enrich thin skills from recon-skills/redteam

Port/merge the richer sibling skill bodies (grounded, `report_count`-backed).
Priority by gap size (measured 2026-07-14):

**Tier 1 (rewrite/merge — big real gap):**
| skill | amaterasu → recon-skills | key missing content |
|---|---|---|
| request-smuggling | 90 → 520L (9 rpt) | H2.CL/H2.TE, CL.0, client-side desync (whole modern family) |
| wordpress-hunting | 409 → 1446L | +1037 |
| race-condition | 477 → 712L (12 rpt) | HTTP/2 single-packet, disclosed citations |
| account-takeover | 143 → 313L (42 rpt) | 12 ATO paths: PKCE bypass, OAuth device-code, cross-tenant Entra |
| mfa-bypass | 108 → 231L (15 rpt) | +123 |
| ssti-hunting | 61 → 221L (14 rpt) | polyglot + engine fingerprint table |
| cors/grpc/supabase/firebase | — | +69 / +91 / +162 / +95 |

**Tier 2 (cherry-pick modern/report-backed vectors into already-deep skills):**
- `xss-hunting` (recon: **174 reports**) — 6 named senior chains (XSS→cache→CDN
  stored; DOM-XSS on /oauth→token capture; SVG+CSP-bypass→token theft).
- `rce-injection` (67 rpt) — CVE gadgets: SpEL CVE-2022-22963, SnakeYAML, Apache
  path-traversal CVE-2021-41773/42013, Args4j/Jenkins CVE-2024-23897, dependency
  confusion, k8s API.
- `idor` (26), `open-redirect` (28), `lfi` (31) — disclosed-report patterns.

After edits, **re-ingest into RAG** (`python3 -m amaterasu.rag.build ingest`) so the
enriched text is retrievable, and the RAG manifest is rewritten.

Reference source map: Spec 2 §10 + `project_external_ref_skills_for_breadth` memory.

## 5. Pillar 5-harvest — structural harvest into rules/validate/strategist

The recon-skills skills share high-value structural sections. Harvest them:
- **`Attack Surface Signals`** (URL patterns / response headers / JS grep) — mine
  into the Spec 2 deterministic rules (`endpoint_matrix`, `TRIAGE_TECH_RULES`,
  `fingerprint`). This makes rule-authoring a harvest from the corpus rather than
  hand-coding, and feeds back into Spec 2.
- **`Gate 0` / `OOB-Or-It-Didn't-Happen`** validation sections — fold into the
  `finding-validation` skill / 7-Q validate gate (esp. the LLM/AI false-positive
  gate: run-twice reproducibility, OOB-exfil-or-nothing).
- **`Chains & Compositions (Senior Hunting)`** — feed the Strategist theory / senior
  consult (`strategist.py`, `pivots.py`) so multi-step chains are proposed.

5-harvest is the highest architectural leverage but also the fuzziest — scope it as
a follow-on sub-slice once 5-inject + 5-content land.

## 6. Units & interfaces

| unit | file | responsibility |
|---|---|---|
| skill kind + section loader | `agent/personas.py` (`load_skill`, new `load_skill_sections`) | section-aware, budget-aware, kind-aware injection |
| dedicated-agent budget | `agent/config.py` (`SKILL_BUDGET_CHARS_DEDICATED`) | larger budget for single-class agents |
| reachability test | `agent/tests/test_skill_reachability.py` (new) | assert every auto-inject skill is emittable |
| orphan-class rules | `agent/endpoint_matrix.py` / `personas.TRIAGE_TECH_RULES` | wire race/websocket/ldap/param-pollution/ato/subdomain |
| enriched skills | `arsenal/skills/<class>/SKILL.md` | Tier 1/2 content ports |
| RAG re-ingest | (command) `rag.build ingest` | make enriched text retrievable |

## 7. Testing

- **Reachability:** `test_skill_reachability` — every `auto-inject` skill resolves
  from ≥1 emittable class; fails on a new orphan.
- **Section loader:** given a SKILL.md with canonical headings, `load_skill_sections`
  returns the priority sections within budget, drops intro; falls back to head-cut
  when headings absent; dedicated budget yields more content than generic.
- **Injection smoke:** `build_context("hunt", cls)` for each Tier-1 class contains
  its `Attack Surface Signals` + a payload section (proving depth reaches the agent).
- **Content parity:** each enriched skill's line count ≥ the recon-skills reference
  minus a tolerance; no broken frontmatter; RAG ingest succeeds and the new sections
  are queryable.
- **No-regression:** existing `test_personas` / `test_endpoint_matrix` green.

## 8. Risks & mitigations

- **Section-aware loader misparses non-canonical skills** → deterministic fallback
  to head-cut; unit test covers the fallback.
- **Enrichment bloats prompts** → mitigated by dedicated-agent single-skill model +
  section priority; generic-path budget unchanged.
- **RAG re-ingest drift** → run full ingest (rewrites manifest); Tier-A eval wiring
  gate re-run after.
- **5-content is large** → strictly ordered by gap size; each skill is an
  independent, reviewable edit; Tier 2 is cherry-pick, not rewrite.

## 9. Explicit non-goals

- No matching-rule vocabulary change (Spec 2) beyond wiring orphan-class skills.
- No quota/concurrency (Spec 3/4).
- 5-harvest deep integration into strategist is a follow-on slice, not blocking
  5-inject/5-content.
- No new vuln classes invented — only reaching + enriching existing skills.

## 10. Adaptation to the landed Spec-4 context (2026-07-15)

This design predates Spec 4's implementation. Reconciled to what actually shipped:

**A. The seam already exists (no-op) — Spec 5 FILLS it, doesn't create it.**
Spec 4 (commit `ab95971`) shipped, byte-identical to today's 6000-char head-cut:
- `personas.load_skill(name, *, budget: int | None = None)` — `budget` overrides the cut.
- `personas.build_context(role, vuln_class=None, *, dedicated=False, skill_budget=None)`
  — threads `skill_budget` into the single `load_skill(...)` call at `personas.py:110`.
- `dispatch.run_agent(..., dedicated=False, skill_budget=None)` — forwards both to `build_context`.
So 3.3's "section-aware loader" is implemented as a NEW `load_skill_sections(name, budget)`
that `build_context` calls **only when `dedicated=True`**; the `dedicated=False` path stays
the exact head-cut (Spec-4 regression anchor — do not change it).

**B. GAP to close — the hunt path does not thread the seam yet.** `hunt_runner.run_hunt`
calls `run_agent("hunt", …)` WITHOUT `dedicated`/`skill_budget`. A wave hunt is ALWAYS
single-class (carries one `vuln_class`), so it is the dedicated agent. Spec 5 threads
`dedicated=True` + `skill_budget=SKILL_BUDGET_CHARS_DEDICATED` from the wave worker
(`orchestrator._hunt_one_lead`) → `run_hunt` → `run_agent("hunt", …)`, so the resolved
single skill is injected in full. `dedicated` is set only when a concrete skill resolved
(`skill_dir_for(vuln_class)` is not None); a no-class root hunt stays on the head-cut/name-only
path. `auth_hunt` (which also inlines `idor-replay`) keeps the head-cut for its second skill.

**C. Catalog source of truth = `agent/vuln_catalog.CATALOG`** (Spec 2, 11 classes; each has a
`skill`). The reachability test (3.2) asserts: every skill referenced by `CATALOG`, by
`personas._ROLE_SKILL`, and by any `auto-inject`-kinded skill resolves via `skill_dir_for`
AND is emittable by ≥1 rule across `CATALOG` ∪ `TRIAGE_TECH_RULES` ∪ `endpoint_matrix._raw_classes`
∪ `_SKILL_ALIASES` targets. Skills reachable ONLY as `_HUNT_DEFAULTS`/rag pulls are `reference`.

**D. Real orphan set** (skills with a dir but no emitting rule → decorative unless marked
`reference`): confirmed candidates `race-condition, websocket-hunting, ldap-injection,
parameter-pollution, subdomain-takeover, account-takeover`. `cors-misconfig` is already
reachable (CATALOG always-on). For each orphan, the reachability test forces a decision:
either add a minimal emitting rule (endpoint_matrix / TRIAGE_TECH_RULES / fingerprint signal,
per 3.2) or mark it `inject: reference`. Do NOT auto-inject an unreachable skill.

**E. Scope of the FIRST Spec-5 plan = pillar 5-inject only** (section loader + dedicated
budget + thread-through + categorization + reachability + orphan decisions). Pillars
**5-content** (enrich thin skills from `recon-skills/redteam`) and **5-harvest** (structural
sections → rules/validate/strategist) are SEPARATE follow-on plans — larger, content-heavy,
independently reviewable. This keeps the wiring plan tight and mock-safe.

**F. Relation to Spec-4 width.** Spec 5 makes each dedicated agent carry its full skill — the
reason parallel width>1 pays off. But enabling `HUNT_WAVE_WIDTH=4` remains a SEPARATE Spec-4
fast-follow gated on the MCP/provider concurrency smoke; 5-inject works at width=1 (dedicated
full-skill injection is orthogonal to concurrency). Do not flip the width default in this plan.

**G. `--mock` unaffected.** The loader + reachability are pure/deterministic; no LLM, no
network. `load_skill_sections` degrades to head-cut on non-canonical skills. `SKILL_BUDGET_CHARS_DEDICATED`
lives in `config.py` (~16–20k).
