# Technique KB & Black-Box Solving Power Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the hunter a structured, machine-readable Technique KB (payloads + injection points + a typed success *oracle*, keyed by `(vuln_class, tech_signature)`) consumed by `payload_forge`, the hunt prompt, and RAG — so leads get explored to a firing, recognizable exploit — plus a generalist regression suite.

**Architecture:** A committed YAML corpus (`knowledge-base/technique-kb/`) loaded by a new deterministic module `agent/technique_kb.py` (load/validate/lookup/seed/render). It grounds `payload_forge` (deterministic seed floor merged *after* cache/LLM), feeds a hunt-prompt TECHNIQUE block (all classes), registers a RAG corpus, and adds an injectable DOM-XSS oracle seam. A quarantined swarm (`tools/technique_kb/`) populates the KB from generic + reverse-engineered sources. Deterministic scanner *execution* is out of scope (peer `feat/lead-quality-scanner-drive` owns it); this closes the *knowledge* half.

**Tech Stack:** Python 3.10, PyYAML (already a dep), pytest, FakeProvider for `--mock`-style tests.

**Spec:** `docs/superpowers/specs/2026-10-19-technique-kb-blackbox-power-design.md` (read its **Review Resolutions** section — it overrides earlier text).

## Global Constraints

- **Generic-only in `agent/`.** No KB entry keyed to a challenge/target name; no `agent/` branch on target identity. Target-specific code only in `tools/technique_kb/` + `eval/`.
- **License.** Never copy Pwning-guide prose/payloads verbatim; re-author generically, `sources` ref only.
- **Degrade-safe.** Every KB consumer returns its pre-KB behavior on empty/malformed KB; `technique_kb` functions NEVER raise into the pipeline (wrap like `payload_forge`).
- **Safety unchanged.** KB payloads still pass `payload_gate.filter_scenarios` + `scope_filter`. Recommend-set = `VULN_CLASS_TOOLS ∩ EXPOSED − human-run-only`; never recommend a non-EXPOSED or human-run tool for auto-use. Do not touch the MCP `EXPOSED` allowlist.
- **Canonical class tokens** from `agent.vuln_catalog` (`normalize_vuln_class`); `oracle.type` ∈ the closed 9-value taxonomy.
- **Oracle shim:** KB `oracle.type` → forge `_ORACLE_TYPES` = {`body-reflection`→`reflect`, `timing-blind`→`timing`, `oob-interaction`→`callback`, `error-leak`→`error`, else→`diff`}; forge scenario gets `oracle.expect=<KB signal>` AND keeps full typed oracle under `kb_oracle`.
- **KB storage is tracked** (`knowledge-base/technique-kb/` is NOT gitignored).

## Review Focus

- **Malformed / partial YAML entry** (missing `oracle`, non-canonical `vuln_class`, empty `payloads`): loader must skip+log it, never crash, and it must not appear in `lookup`/coverage. → Task 1 test.
- **Blank / editorialized `vuln_class` reaching a consumer** (`""`, `"sqli (union-based)"`): must be coerced/normalized before lookup/recommend; blank yields `[]`, never a crash or a blank recommendation. → Task 2 + Task 5 tests.
- **Stale pre-KB `payload_forge` cache hit** suppressing the deterministic floor: seeds must still be unioned on the cache-hit path. → Task 4 test.
- **DOM oracle with no backend** (`dom_oracle_fn` returns `None`): must read as "unknown", never a false confirm. → Task 7 test.
- **KB entry leaking a challenge/target name** into committed content: a curated-denylist test fails CI. → Task 9 test.

---

### Task 1: KB schema, loader, oracle shim, seed entries

**Files:**
- Create: `agent/technique_kb.py`
- Create: `knowledge-base/technique-kb/sqli/login-tautology.yml`, `knowledge-base/technique-kb/xss/dom-reflected-marker.yml`, `knowledge-base/technique-kb/idor/sequential-object-ref.yml`
- Test: `agent/tests/test_technique_kb.py`

**Interfaces:**
- Produces: `ORACLE_TYPES: frozenset[str]` (the 9 values); `shim_oracle_type(kb_type: str) -> str` (→ forge type); `load(root: Path | None = None) -> list[dict]` (validated entries, bad ones skipped); `_fp_blob` reused from `tool_playbook`; `_lead_blob(lead: dict | None) -> str`.

- [ ] **Step 1: Write failing tests** in `test_technique_kb.py`:
  - `test_load_skips_malformed`: a dir with one valid + one missing-`oracle` + one bad-`vuln_class` entry → `load()` returns only the valid one; no raise.
  - `test_every_entry_valid`: `load()` over the real `knowledge-base/technique-kb/` → every entry has canonical `vuln_class`, `oracle.type in ORACLE_TYPES`, ≥1 `payloads`.
  - `test_shim_oracle_type`: `body-reflection→reflect`, `timing-blind→timing`, `oob-interaction→callback`, `error-leak→error`, `dom-render→diff`, `auth-state-change→diff`.
- [ ] **Step 2: Run — expect FAIL** (`ModuleNotFoundError: technique_kb`). `pytest agent/tests/test_technique_kb.py -v`
- [ ] **Step 3: Write the 3 seed YAML entries** per the spec schema (generic; `sources` refs only). `dom-reflected-marker.yml` uses `oracle.type: dom-render`; `login-tautology.yml` uses `auth-state-change`; `idor` uses `data-exfil-match`.
- [ ] **Step 4: Implement `agent/technique_kb.py`** — `ORACLE_TYPES`, `shim_oracle_type`, `_lead_blob`, and `load()` (glob `**/*.yml`, `yaml.safe_load`, validate each in a try/except, skip+log invalid via optional `elog`). Reuse `tool_playbook._fp_blob`.
- [ ] **Step 5: Run — expect PASS.**
- [ ] **Step 6: Commit** (`feat(technique-kb): schema + loader + oracle shim + seed entries`).

### Task 2: `lookup()` + `render_technique_block()`

**Files:** Modify `agent/technique_kb.py`; Test `agent/tests/test_technique_kb.py`.

**Interfaces:**
- Consumes: Task 1 `load`, `_fp_blob`, `_lead_blob`.
- Produces: `lookup(vuln_class: str, fingerprint: dict, *, lead: dict | None = None, limit: int = 6) -> list[dict]`; `render_technique_block(techs: list[dict]) -> str`.

- [ ] **Step 1: Failing tests:**
  - `test_lookup_canonicalizes_and_matches`: editorialized class `"sqli (union)"` + a fingerprint whose blob contains `sqlite` → returns the sqli entry; blank class → `[]`.
  - `test_lookup_surface_matches_lead`: a login entry whose `tech_signature.surface=[login]` matches a `lead={"url": ".../rest/user/login"}` but not an unrelated lead.
  - `test_lookup_ranks_impact_first`: given two entries, the `impact_class: true` one sorts first.
  - `test_render_block_contains_oracle_and_injection`: rendered string names the injection point and the oracle signal; empty list → `""`.
- [ ] **Step 2: Run — expect FAIL.**
- [ ] **Step 3: Implement** `lookup` (normalize class; `backend` tokens matched against `_fp_blob(fingerprint)`, `surface` tokens against `_lead_blob(lead)`; token-overlap score; impact_class first, then specificity; cap `limit`) and `render_technique_block`.
- [ ] **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** (`feat(technique-kb): lookup + prompt block renderer`).

### Task 3: `seed_payloads()` (forge-contract scenarios)

**Files:** Modify `agent/technique_kb.py`; Test `agent/tests/test_technique_kb.py`.

**Interfaces:**
- Consumes: Task 2 `lookup`, Task 1 `shim_oracle_type`.
- Produces: `seed_payloads(vuln_class: str, fingerprint: dict, *, lead: dict | None = None) -> list[dict]` — each scenario `{payload, injection_point, oracle:{type:<forge type>, expect:<signal>}, kb_oracle:<full typed oracle>, mutations:[...]}`.

- [ ] **Step 1: Failing tests:**
  - `test_seed_payloads_forge_shaped`: for `sqli` with a KB entry → each scenario has non-empty `oracle.expect`, `oracle.type in payload_forge._ORACLE_TYPES`, and a `kb_oracle` dict carrying the original `type`.
  - `test_seed_payloads_unknown_class_empty`: class with no entry → `[]`; never raises.
- [ ] **Step 2: Run — expect FAIL.**
- [ ] **Step 3: Implement** `seed_payloads` (expand `lookup` entries → one scenario per payload, apply `shim_oracle_type`, attach `kb_oracle`). Import `_ORACLE_TYPES` from `payload_forge` in the test only.
- [ ] **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** (`feat(technique-kb): seed_payloads forge-shaped scenarios`).

### Task 4: `payload_forge` deterministic seed floor

**Files:** Modify `agent/payload_forge.py` (`forge`, ~241-295); Test `agent/tests/test_payload_forge_kb_seed.py`.

**Interfaces:**
- Consumes: Task 3 `technique_kb.seed_payloads`.
- Produces: unchanged `forge()` signature; behavior: KB seeds unioned into the returned `allowed` set on BOTH cache-hit and cache-miss paths, after each produces its scenarios, before the final renumber. Seeds pass `filter_scenarios` + `scope_filter`; seeds are NOT written to `cache_put`.

- [ ] **Step 1: Failing tests** (FakeProvider returning `{"data": []}` = empty LLM):
  - `test_forge_floor_on_empty_llm`: KB-covered class, no cache → `forge()` returns ≥1 scenario carrying a non-empty `kb_oracle`.
  - `test_forge_floor_on_stale_cache_hit`: pre-seed the ledger cache with a pre-KB entry (no `kb_oracle`) → `forge()` still returns ≥1 scenario with `kb_oracle` (floor applied on cache hit).
  - `test_forge_seeds_not_cached`: after a miss, the cache entry written contains only LLM-forged scenarios, not the seeds.
- [ ] **Step 2: Run — expect FAIL.**
- [ ] **Step 3: Implement** — compute `seeds = technique_kb.seed_payloads(vc, fingerprint, lead=item)` once; union (dedup by payload+injection_point) into `allowed` after the cache-hit return path and after the miss path, re-gate+scope the unioned set, renumber; keep `cache_put(key, <llm base only>)`. Wrap in the existing try/except.
- [ ] **Step 4: Run — expect PASS**, plus the existing `payload_forge` suite stays green.
- [ ] **Step 5: Commit** (`feat(payload-forge): deterministic KB seed floor, cache-safe`).

### Task 5: Recommend-set (`DRIVE_TOOLS`) + blank-class guard

**Files:** Modify `agent/technique_kb.py` (add `recommend_tools`); Test `agent/tests/test_technique_kb.py`.

**Interfaces:**
- Produces: `recommend_tools(vuln_class: str) -> list[str]` — `VULN_CLASS_TOOLS[canonical] ∩ EXPOSED − human-run`, `[]` for blank/unknown.

- [ ] **Step 1: Failing tests:**
  - `test_recommend_only_exposed`: for every class in `VULN_CLASS_TOOLS`, `recommend_tools` ⊆ the EXPOSED set and excludes `{fuxploider, multipart-mutator, h1-race, x8, wpscan, chrome?}` per the EXPOSED allowlist (chrome allowed iff in EXPOSED).
  - `test_recommend_blank_class_empty`: `""` and `"sqli (union)"` → `recommend_tools` handles via normalize (`"sqli (union)"`→sqli tools; `""`→`[]`).
- [ ] **Step 2: Run — expect FAIL.**
- [ ] **Step 3: Implement** `recommend_tools` — import the EXPOSED tool-name set from `agent/mcp/arsenal_mcp_server.py` (guard import; fall back to a module-level curated constant `_EXPOSED_FALLBACK` if the MCP module can't import), intersect, drop the human-run constant list.
- [ ] **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** (`feat(technique-kb): EXPOSED-filtered tool recommend-set`).

### Task 6: Hunt-prompt TECHNIQUE block wiring

**Files:** Modify the hunt body builder (`agent/dispatch.py` `_forge_body`-adjacent, or `agent/hunt_runner.py` where the lead prompt is assembled — whichever composes the per-lead hunt body); Test `agent/tests/test_technique_block_wiring.py`.

**Interfaces:**
- Consumes: Task 2 `render_technique_block`, `lookup`; Task 5 `recommend_tools`.
- Produces: the per-lead hunt body includes the TECHNIQUE block for the lead's class (all classes, incl. idor/auth-bypass) when the KB has a match; absent when none.

- [ ] **Step 1: Failing test** `test_hunt_body_includes_technique_block`: build a hunt body for an `idor` lead with a matching KB entry → body contains the rendered block + the recommended tool name; for a class with no KB entry → body unchanged.
- [ ] **Step 2: Run — expect FAIL.**
- [ ] **Step 3: Implement** — prepend `render_technique_block(lookup(vc, fp, lead=item))` + a one-line "recommended tool: …" from `recommend_tools` into the body builder; degrade-safe.
- [ ] **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** (`feat(hunt): inject KB TECHNIQUE block into the lead prompt`).

### Task 7: DOM-XSS oracle seam

**Files:** Create `agent/xss_dom_oracle.py`; Test `agent/tests/test_xss_dom_oracle.py`.

**Interfaces:**
- Produces: `dom_marker_executed(url: str, marker: str, *, dom_oracle_fn) -> bool | None` — `True` if the rendered-DOM snapshot from `dom_oracle_fn(url, marker)` shows the executing marker, `False` if present-but-escaped/absent, `None` if `dom_oracle_fn` returns `None` (no backend / error).

- [ ] **Step 1: Failing tests** with a fake `dom_oracle_fn`:
  - executing marker in snapshot → `True`; escaped marker → `False`; `dom_oracle_fn` returns `None` → `None` (never `True`).
- [ ] **Step 2: Run — expect FAIL.**
- [ ] **Step 3: Implement** the pure assertion over the snapshot; `dom_oracle_fn` injected (default `None`-returning stub). No browser client built here.
- [ ] **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** (`feat(xss): injectable DOM-render oracle seam`).

### Task 8: RAG `technique-kb` corpus

**Files:** Modify `rag/ingest.py` (`_iter_sources` / `meta_from_frontmatter` ~lines 31-104); Test `rag/tests/test_ingest_technique_kb.py`.

**Interfaces:**
- Produces: `_iter_sources()` yields `(path, "technique-kb")` for `knowledge-base/technique-kb/**/*.yml`; each entry chunks to one `Chunk` with `source="technique-kb"` and metadata `vuln_class`, `oracle_type`.

- [ ] **Step 1: Failing test** `test_technique_kb_ingested`: ingest over a temp technique-kb dir → ≥1 chunk tagged `source=technique-kb` with `vuln_class` metadata.
- [ ] **Step 2: Run — expect FAIL.**
- [ ] **Step 3: Implement** — add the corpus to the source iterator + a YAML→Chunk path (title=`title`, body=injection+payloads+oracle text).
- [ ] **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** (`feat(rag): index technique-kb corpus`).

### Task 9: Curated no-leak denylist test

**Files:** Test `agent/tests/test_technique_kb_no_leak.py`.

- [ ] **Step 1: Write test** `test_no_challenge_names_in_kb_or_agent`: a curated literal `DENY = {"bjoern", "juice shop", "score board", "morty", ...}` (challenge/target identities) → assert none appears (case-insensitive, word-boundary) in any `knowledge-base/technique-kb/**/*.yml` or in `agent/technique_kb.py`. Comment: curated, never derived from `challenges.yml`.
- [ ] **Step 2: Run — expect PASS** (nothing leaks yet). If it fails, fix the offending entry.
- [ ] **Step 3: Commit** (`test(technique-kb): curated no-leak guard`).

### Task 10: KB↔challenge coverage metric (eval, informational)

**Files:** Create `eval/technique_coverage.py`; Test `eval/tests/test_technique_coverage.py`.

**Interfaces:**
- Produces: `coverage(kb: list[dict], challenge_classes: list[str]) -> float` — fraction of canonical vuln-classes present among JuiceShop challenge categories that have ≥1 KB entry.

- [ ] **Step 1: Failing test** `test_coverage_threshold`: with a fixture class list + the real KB → `coverage(...) >= THRESHOLD` (set `THRESHOLD = 0.0` initially; raised in Task 11 after the swarm fills the KB). Pure function, no network.
- [ ] **Step 2: Run — expect FAIL** then implement the pure function.
- [ ] **Step 3: Run — expect PASS. Commit** (`feat(eval): technique-KB coverage metric`).

### Task 11: Build swarm — populate the full KB

**Files:** Create `tools/technique_kb/merge.py` (+ `tools/technique_kb/README.md`); generates `knowledge-base/technique-kb/**`. Raise Task 10 `THRESHOLD`.

**Interfaces:**
- Consumes: Task 1 schema. `merge.py` is deterministic: reads miner candidate JSON from `tools/technique_kb/_candidates/`, dedups by `(vuln_class, normalized-payload-set, oracle.type)`, validates against the schema, writes YAML entries.

- [ ] **Step 1: Write `merge.py`** + a unit test `tools/technique_kb/test_merge.py` (dedup + schema-enforce on a tiny fixture; FAIL→implement→PASS).
- [ ] **Step 2: Run the miner swarm** — dispatch parallel `Agent` subagents (one per source: PayloadsAllTheThings, in-repo bugbountydaily+skills, juiceshop-technique via `challenges.yml`+guide-as-reference, web-discover) each writing candidate JSON to `_candidates/`. Each prompt carries the Global Constraints (generic-only, license, schema).
- [ ] **Step 3: Run `merge.py`** → populated `knowledge-base/technique-kb/`. Re-run Task 1/2/9 tests (schema + no-leak) over the full corpus; fix any entry that fails.
- [ ] **Step 4: (optional, bounded) validators** — fire each payload at the LOCAL owned Juice Shop, annotate `validated`. Skip if Juice Shop not running; never external.
- [ ] **Step 5: Raise Task 10 `THRESHOLD`** to the achieved coverage (guard against regressions). Run `eval/tests` + full `{agent,rag}/tests`.
- [ ] **Step 6: Commit** (`feat(technique-kb): swarm-built generic technique corpus`).

---

## Self-Review notes

- **Spec coverage:** KB schema (T1) · loader/lookup/render (T1,T2) · seed_payloads+shim (T3) · forge grounding (T4) · routing/recommend knowledge-half (T5,T6) · DOM-XSS oracle (T7) · RAG (T8) · tests 1-8 of the spec (T1,T2,T3,T4,T5,T7,T9,T10) · swarm (T11). Deterministic force-run execution = descoped (R2, deferred to lead-quality) — intentionally no task.
- **Review Focus:** each of the 5 lines maps to a task test (T1, T2/T5, T4, T7, T9).
- **Proportion:** plan carries signatures + test names + exact values; bodies only where an algorithm isn't determined. Swarm content volume lives outside the plan (generated).
