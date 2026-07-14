# Endpoint × vuln-class matrix — design

**Date:** 2026-07-14
**Status:** approved-for-planning
**Context:** sub-project on branch `fix/hunt-breadth-js-miner`. Follows the JS-miner
breadth + agility work. See memory `project_js_miner_https_proxy_hardwire`.

## Problem

The JS-catalog miner reaches a rich SPA surface (Juice Shop: 0 → 62 endpoints), and
the hunt is now fast (7.7h → 94min). But impact is stuck at 13%: **covering endpoints
is not the same as covering the vuln-classes each endpoint exposes.**

`js_api_miner.classify_catalog_entry` assigns **exactly one** class per endpoint from
its CRUD shape — `business-logic` (state-change on sensitive), `idor` (id in path), or
`generic`. `catalog_to_surface` then emits **one** surface item per endpoint with
`param=""`. Consequences, measured in the `agile-verify` run:

- Injection classes (`xss`, `sqli`, `ssti`, `lfi`, …) on an endpoint's **params** are
  never dispatched. `/rest/products/search?q=` is hunted as `generic`, never as
  `xss`-on-`q` or `sqli`-on-`q`.
- Query params are dropped entirely: `normalize_path` strips `?…`, and the surface item
  carries `param=""`, so the hunter has no param to attack.
- The classes hunted in `agile-verify` were only `business-logic / idor / generic / ssti
  / endpoint-enum` — **`xss` was never hunted**. The prior run's 9 XSS findings came from
  the Strategist *pivoting* an xss lead by luck, not from systematic coverage.

Net: `xss 0/5`, `broken-auth 0/4`, `misc 0/6` stay at zero **despite the hunter reaching
the surface**, because the surface→lead mapping is one-class-per-endpoint.

### Third gap: triage's `suspected` classes are discarded when surface exists

A wiring audit (memory `project_pipeline_wiring_audit`) found `orchestrator.py`'s worklist
build is `if seeded: … elif suspected: …` — so whenever a host has ANY seeded surface
(js-catalog / crawl), triage's `suspected` host-level vuln classes are thrown away. Triage
pays an LLM call to produce them, and on every real target (which now always has mined
surface) they never become leads. This is the *other* reason `xss` went unhunted in
`agile-verify` even though triage listed it as suspected: the seeded branch won and the
suspected branch never ran.

The audit also flagged pure dead-data to clean up while we are here:
`fingerprint.js.sourcemaps` (computed, never consumed — and a missed source of endpoints),
and `apex.state["intel"]` + the `intel` param threaded to `_hunt_body` (write-only /
ignored; the live intel path is fresh_intel → RunMemory → `mcp__memory__recall`).

The fingerprint phase runs katana + ffuf + gau and stores their in-scope URLs in
`state.fingerprint.js.endpoints`, and leaklens secrets in `state.fingerprint.js.secrets`.
But **those endpoints are never converted to hunt surface** — only `crawl` (browser) and
`js-catalog` (bundle) produce surface items. The fingerprint endpoints reach the hunt
only weakly, as lowercased tokens for skill/tool selection (`personas.py`,
`tool_playbook.py`); no lead is ever created for a path ffuf/gau/katana discovered, and
the leaklens secrets reach the hunter through no channel at all. So content-discovery and
historical-URL recon is paid for and then largely discarded before the hunt.

## Goal

For each mined endpoint, deterministically emit hunt leads covering the **set** of
vuln-classes that endpoint's (method, path, params) actually exposes — each carrying the
concrete param to attack — ranked so the highest-value (endpoint × class) pairs are
hunted first within the existing budget. Deterministic code only (design philosophy);
no new LLM phase.

## Self-review finding (2026-07-14): unify, don't duplicate

Reviewing the existing recon→surface flow first (as asked), there are **two** surface
classifiers today and both are single-class:

- `crawl.classify_endpoint` — **param-aware and multi-signal** (auth path → auth-bypass;
  redirect param → open-redirect; id param → idor; reflect param → xss; state → business-
  logic), but a first-match if-chain that returns **one** class. `endpoints_to_surface`
  emits one item per param, all carrying that single class.
- `js_api_miner.classify_catalog_entry` — CRUD-only (business-logic/idor/generic), **no
  params at all**.

So the JS-catalog path uses the weaker classifier, and even the crawl path never emits
`sqli` (only `xss` on a reflected param) and never more than one class per endpoint. The
right design is therefore to **unify**: promote the richer `classify_endpoint` into a
shared *matrix* that returns ALL matching classes, add the missing injection pairings
(sqli alongside xss; nosqli/sqli on bodies), and route BOTH crawl and js-catalog surfaces
through it. This fixes coverage for the authenticated (crawl) path too, not just the
mined path, and removes a duplicate classifier.

## Design

A shared matrix classifier (generalized from `crawl.classify_endpoint`) plus param
extraction for the js-catalog path. Nothing downstream changes — the worklist, budget,
ranking (`rank_surface`), dispatch, and skills already consume `{url, param, vuln_class,
tier, rank_boost}` surface items and already map a class (or list) → skill
(`personas.skill_dir_for` / `_first_mappable`). New shared module
`agent/endpoint_matrix.py` so neither `crawl.py` (already 40KB) nor `js_api_miner.py`
grows a second responsibility.

### 1. Param extraction (new)

The miner currently drops query strings. Add extraction so endpoints carry their params:

- `extract_query_params(js_text) -> {path: [param, …]}` — from bundle call-sites, capture
  query keys the SPA appends: `?q=`, `&search=`, `?id=…`, template-literal
  `` `/x?limit=${…}` ``. Regex over the same `.verb(base+"/path?a=…&b=…")` forms already
  matched by `_VERB_CALL`.
- `infer_params(method, path) -> [param, …]` — fallback when no literal params are
  visible: a `{id}` path segment yields an `id` param; a search/list path
  (`/search`, `/find`, `/query`) yields the conventional `q`; a POST/PUT yields a
  `body` sentinel so body-injection classes still get a lead.

`catalog` entries gain an optional `params: [str]` field (empty list preserved for
paramless endpoints — those still get path-level classes like `idor`).

### 2. The matrix (new shared module) — `endpoint_matrix.endpoint_vuln_classes(ep) -> [(class, param, tier, rank)]`

Generalize `crawl.classify_endpoint` (which returns one class) into a shared function
that returns the FULL list of `(vuln_class, param, impact_tier, rank_boost)` a normalized
endpoint `{method, path, params, sensitive, resource}` exposes. `crawl.classify_endpoint`
is deleted and both callers use the shared module. Rules (a param-bearing endpoint
matches several; a paramless one still matches path/method rules):

| Signal on the endpoint | Classes emitted (param) |
|---|---|
| any reflected/query param | `xss`, `sqli` on that param |
| body-accepting (POST/PUT/PATCH) | `sqli`, `nosqli` on `body`; `csrf` (state-change) |
| `{id}` in path | `idor` (path) |
| state-change **and** sensitive path | `business-logic` (the money/PII mutation) |
| param name ∈ {file,path,doc,template,page,include} | `lfi`, `ssti` on that param |
| param name ∈ {url,uri,dest,redirect,next,return,callback} | `ssrf`, `open-redirect` on that param |
| path ∈ {login,token,password,reset,auth,session} | `auth-bypass`, `sqli` (login bypass) |
| XML content-type / `.xml` path | `xxe` on `body` |

Only classes that resolve to a real skill (`skill_dir_for`) are emitted — an unknown
class is dropped, never dispatched. The rule table lives as data (a list of
`(predicate, classes)`), so adding a class is a one-line data edit, not control-flow.

### 3. Ranking & de-explosion

Emitting several leads per endpoint multiplies the worklist (≈25 endpoints × 2-3 classes
≈ 50-75 leads) against a budget of 25. So ranking must put the right pairs in the top
slice:

- `impact_tier` per (endpoint × class): money/PII mutation (business-logic) tier-1;
  injection on a reflected param of a sensitive/search endpoint tier-1; idor tier-2;
  injection on a generic endpoint tier-2; everything else tier-3. Reuse the existing
  `rank_surface` (tier + rank_boost) — no new ranker.
- **Per-endpoint cap:** at most `MATRIX_CLASSES_PER_ENDPOINT` (default 3) leads per
  endpoint, highest-tier first, so one endpoint can't monopolize the budget.
- **Dedup:** the Worklist key is already `(url, param, vuln_class)`, so identical pairs
  collapse for free; the matrix just must not emit exact dupes.
- Log (via `catalog_to_surface`'s existing print) the emitted-vs-capped counts so a
  silenced long tail is visible, not hidden.

### 4. Wiring (change) — both surface builders use the shared matrix

- `crawl.endpoints_to_surface`: replace the per-endpoint `classify_endpoint` call with
  `endpoint_vuln_classes(ep)`, emit one surface item per returned `(class, param)` tuple
  (capped per endpoint), `case="authed-endpoint"`, `source="crawl"`.
- `js_api_miner.catalog_to_surface`: build a normalized endpoint from each catalog entry
  (path + extracted/inferred params + method + sensitive), call `endpoint_vuln_classes`,
  emit one item per tuple, `case="js-catalog"`, `source="js_api_miner"`.

Back-compat: an endpoint that matches no rule falls back to a single generic lead, so no
endpoint is silently dropped, and both paths keep their existing `case`/`source` tags.

### 5. Reuse recon-tool output (fingerprint endpoints + secrets)

Close the second gap so katana/ffuf/gau/leaklens output actually reaches the hunt:

- **Fingerprint endpoints → surface.** When a host's `fingerprint.js.endpoints` is
  populated, normalize each URL to an endpoint (method GET, path, query params via the
  same `extract_query_params`) and run it through `endpoint_vuln_classes`, seeding surface
  items with `case="recon-endpoint"`, `source="fingerprint"`. This makes every path ffuf
  brute-forced, gau pulled from history, and katana crawled a ranked, class-tagged hunt
  lead — the third surface source through the one shared matrix. Deduped against the
  crawl/js-catalog surface by the Worklist key.
- **Secrets → high-priority intel.** Ingest `fingerprint.js.secrets` (+ the existing
  crawl secrets) into RunMemory as intel records tagged `secret`, so the retrieval-first
  hunter recalls "this host leaked an API key / token / S3 URL" when it orients a lead. A
  secret that is itself a credential/endpoint (e.g. an internal API base) also seeds a
  surface lead. This uses the existing `MemoryWriter`/intel-ingest path — no new channel.

- **Sourcemaps → more endpoints (dead-data → source).** `fingerprint.js.sourcemaps` is
  computed and never used. Feed each in-scope `.map` URL to the js-catalog miner: a source
  map inlines the original (un-minified) source, whose paths/`.get(base+"/…")` call-sites
  `mine_endpoints` already parses. So the same miner, pointed at the sourcemap body, yields
  endpoints the minified bundle hid — routed through the matrix like any other endpoint.
  Fail-open per map (a map that won't fetch/parse is skipped).

Wiring lives in the orchestrator right after `set_fingerprint(fp)` (≈ orchestrator.py:644):
build the recon-endpoint surface, mine sourcemaps, and drain secrets to memory — all
fail-open.

### 6. Merge triage `suspected` with the seeded surface (close the third gap)

The worklist build changes from `if seeded: … elif suspected: …` to **union**: when a host
has seeded surface, still append its top `SPECIALIZED_PER_HOST` triage-`suspected`
host-level leads (`case="suspected"`, `param=""`, url=host root) after the ranked surface,
deduped by the Worklist key. So a class triage flagged (e.g. `xss`) is hunted whether or
not an endpoint-level rule also produced it — the surface leads and the host-hypothesis
leads coexist, ranking + the budget decide order. This is the smallest change that stops
throwing away the triage LLM's output; it does not touch triage itself.

### 7. Dead-data cleanup (audit hygiene, same PR)

- Remove `Apex.add_intel` + `state["intel"]` and the ignored `intel` param threaded through
  `_hunt_body` / `_run_consult` — the live intel path is fresh_intel → RunMemory →
  `mcp__memory__recall`; the blackboard copy is write-only and the prompt param is
  explicitly "no longer rendered". Pure deletion, no behavior change (a regression test
  asserts the hunt still recalls intel from memory).
- `mcp__hackerone__*` stays allowed (cheap, occasionally useful for program context) but is
  documented as operator-optional; `caido` is dropped from the MCP registry unless/until a
  hunt path calls it (burp is the proxy). Registry/doc edit only — out of scope for code.

## What does NOT change

The `Worklist` class + its `(url, param, vuln_class)` key, `rank_surface`,
`compute_hunt_budget` (+ `HUNT_SURFACE_BUDGET_CAP`), dispatch, `_first_mappable`/
`skill_dir_for`, the hunt prompt, the gates. (The orchestrator's *raw_items assembly*
does change — §6's suspected-union — but the Worklist it feeds does not.) The matrix only
changes *which surface items exist*; everything downstream already handles a param-bearing,
class-tagged, ranked surface item. `classify_catalog_entry` and `classify_endpoint` are
removed (their callers move to the shared matrix); their existing unit tests migrate to
`test_endpoint_matrix.py`.

## Testing

Pure functions → table-driven unit tests. Param extraction in
`test_js_api_miner.py`; the shared matrix in a new `test_endpoint_matrix.py` (the old
`classify_endpoint`/`classify_catalog_entry` cases migrate here):

- `extract_query_params`: `?q=`, `&a=&b=`, template-literal params, none → empty.
- `infer_params`: `{id}` → `id`; `/search` → `q`; POST → `body`.
- `endpoint_vuln_classes`: a search endpoint with a query param emits xss+sqli on that
  param; an `{id}` GET emits idor; a POST money endpoint emits business-logic + csrf +
  sqli/nosqli on body; a `?redirect=` param emits ssrf + open-redirect; a `/login` path
  emits auth-bypass + sqli; a paramless generic endpoint still emits its one generic
  lead (back-compat); an unknown class never appears.
- Per-endpoint cap: an endpoint matching 5 classes yields ≤3 leads, highest-tier kept.
- `catalog_to_surface` integration: one Juice-Shop-shaped catalog → surface contains a
  distinct (url, param, vuln_class) item for xss-on-q and sqli-on-q of the search
  endpoint; every item carries a non-generic vuln_class where a rule matched.
- Fingerprint-endpoint source: a fingerprint with `js.endpoints=[".../search?q=…", "/admin"]`
  produces `case="recon-endpoint"` surface items routed through the matrix (xss+sqli on
  `q`, auth-bypass on `/admin`), deduped against crawl/js-catalog by the Worklist key.
- Secrets → memory: `js.secrets` are ingested as `secret`-tagged intel records
  (assert via the MemoryWriter fake); a credential-like secret also seeds a surface lead.
- Suspected merge (orchestrator test): a host with BOTH seeded surface and a suspected
  `xss` class produces a worklist containing the ranked surface leads AND an
  `case="suspected"` xss host-lead — the old `elif` dropped the latter.
- Sourcemap mining: a `.map` body containing `.get(base+"/rest/x")` yields that endpoint
  in the surface (via the js miner), deduped against the bundle catalog.
- Intel cleanup regression: with `add_intel`/`state["intel"]` removed, a mock run still
  ingests analyst intel into RunMemory (the recall path is intact); `state` no longer
  carries an `intel` key.

A follow-up eval (`--sha matrix-verify`) is the acceptance gate: `xss` and
`broken-auth` should move off zero, injection coverage should rise, with 0 false
positives and no return to multi-hour runtime.

## Risks & mitigations

- **Lead explosion vs budget** → per-endpoint cap (3) + tier ranking + the surface budget
  cap (25) already bound it; the ranking, not a bigger budget, decides coverage.
- **False positives from spraying classes** → the 3 deterministic gates + the XSS
  execution-semantics bar (already committed) still own promotion; the matrix only
  proposes leads, it never confirms.
- **Over-fitting to Juice Shop** → rules key off generic web signals (reflected param,
  id path, file/url param names, auth path), not Juice-Shop specifics; the rule table is
  data so it stays auditable.
- **Param extraction misses** → `infer_params` fallback guarantees every endpoint still
  yields at least a path/method-level lead, so coverage never regresses below today.
