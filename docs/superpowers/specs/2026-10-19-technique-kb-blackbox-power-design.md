# Technique KB & Black-Box Solving Power — Design

**Date:** 2026-10-19
**Status:** Draft for review
**Author:** hunt-infra session (Opus)

## Intent & Why

amaterasu's Juice Shop impact rate is flat (~19%, peak 27%). Telemetry
(`project_flat_impact_root_cause_2026_10_19`, `project_telemetry_analysis_2026_10_19`)
shows the failure is NOT "can't find the surface" — it is **"generates a
candidate/lead but never explores it to a confirmed, firing exploit."** The 2026-10-19
miss rollup is **91/91 `hunted-empty`** (lead hunted, returned empty), with a blank
`vuln_class` column. Three concrete generic gaps sit under that number:

1. **No "what to inject / how to recognize victory" knowledge at the point of the
   hunt.** The hunter gets a lead but no grounded payload set *and no oracle* (the
   signal that proves success). `payload_forge` exists but is LLM-only, runs for just
   10 `PAYLOAD_CLASSES`, and emits no explicit success-oracle.
2. **Scanners never fire** — dalfox/xsstrike/arjun/x8/ffuf = 0/772 tool_calls on the
   10-19 run. `VULN_CLASS_TOOLS` maps class→tool but it is a *suggestion* in the hunt
   prompt, never a deterministic drive.
3. **No DOM/client-render oracle** — Juice Shop (and any SPA) renders XSS client-side;
   the hunt judgment + `xss_probe` only check server-body reflection, so DOM-XSS is
   structurally uncatchable.

The lever this project builds: a **structured, machine-readable Technique KB** keyed by
`(vuln_class, tech_signature)` carrying, per technique: injection-point patterns,
base payloads (mutation-expandable), and — the missing piece — an **explicit success
oracle**. It is consumed BOTH deterministically (by `payload_forge` and the hunt-prompt
builder) AND by RAG (indexed like skills). JuiceShop + the Pwning companion guide +
PayloadsAllTheThings + web-discovered educational corpora are the **reverse-engineering
source material** for *generic* techniques — never an answer key.

## Goals

- A versioned, schema-validated **Technique KB** (`knowledge-base/technique-kb/`,
  one YAML entry per technique) covering every canonical `vuln_class`, each with
  ≥1 payload and exactly one typed `oracle`.
- A loader/consumer module (`agent/technique_kb.py`) exposing
  `lookup(vuln_class, fingerprint) -> list[Technique]`, a hunt-prompt **TECHNIQUE
  block** renderer (all classes), and payload-seeding for `payload_forge`
  (PAYLOAD_CLASSES).
- **Deterministic routing**: a matching lead forces the right scanner/tool to actually
  run (closes gap 2), generically.
- A **generic DOM/client-render oracle** (drive chrome, check rendered DOM / dialog /
  script-exec) wired into the XSS path (closes gap 3) — helps any SPA target.
- A **build swarm**: parallel miner agents extract candidate techniques from the
  sources, a deterministic merger normalizes to the KB schema, parallel validator
  agents fire each candidate against the **local, owned** Juice Shop and annotate
  `fired` / `oracle_ok`.
- **Generalist Tier-A ($0, mock) regression tests** for every automatable invariant
  below.

## Non-Goals

- NOT replacing the LLM `payload_forge` — the KB *seeds and grounds* it.
- NOT a new auto-LLM phase. KB lookup + routing + oracle are deterministic code.
- NOT redistributing Pwning-guide text (it is **CC BY-NC-ND**: no-derivatives). We
  extract the *technique* and author our own generic payload entries, with a source
  attribution ref only.
- NOT a Juice Shop score chase.

## Anti-Goals (would make this a failure even if it "works")

- Any KB entry keyed to a Juice Shop challenge name, or any `agent/` logic that
  branches on a challenge/target identity. Litmus (`feedback_generic_over_juiceshop`):
  *would this entry help on an arbitrary target?* If no, it does not ship.
- Target-specific code leaking out of the quarantined build/validation infra
  (`tools/technique_kb/`, `eval/`) into the pipeline (`agent/`).

## Constraints

- **Generic-only in `agent/`.** JuiceShop-specific code allowed ONLY in the
  build/validation tooling and eval adapter.
- **License.** Pwning guide = CC BY-NC-ND → never copy its prose/payloads verbatim;
  re-author generically. PayloadsAllTheThings = permissive but still re-authored into
  our schema with a source ref.
- **Safety unchanged.** KB payloads pass the existing `payload_gate` (destructive
  payloads dropped before mutation), `scope_gate`, and the MCP `EXPOSED` allowlist.
  Human-run-only tools (fuxploider, multipart-mutator, h1-race, zero-day-fuzzer) stay
  out of any deterministic auto-drive — routing only forces tools already in `EXPOSED`.
- **Validation target discipline.** Validators run ONLY against the local owned
  deliberately-vulnerable Juice Shop (loopback, `--egress off`). No external targets.
- `POOL_SIZE`/MCP-session and watchdog limits unchanged; validation is bounded (budget
  + per-payload wall-clock cap).

## The KB Schema (decided)

`knowledge-base/technique-kb/<vuln_class>/<slug>.yml`. One technique per file:

```yaml
id: sqli-login-tautology            # stable, unique, generic (never a challenge name)
vuln_class: sqli                    # MUST be a canonical token (agent.vuln_catalog)
title: Auth bypass via SQL tautology in a login field
tech_signature:                     # generic preconditions that MATCH a lead/fingerprint
  surface: [login, auth-endpoint]   # free tokens matched against lead + fingerprint blob
  backend: [sql, sqlite, mysql, postgres]   # optional; empty = class-generic
injection_points:                   # generic WHERE patterns
  - {in: json-body, field: "email|username|user|login"}
  - {in: query-param, field: "*"}
payloads:                           # base payloads; mutation-expandable
  - "' OR 1=1--"
  - "' OR '1'='1"
  - "admin'--"
mutations: [url-encode, double-encode, comment-variant, case-toggle]   # payload_mutate ops
oracle:                             # THE missing piece — how to recognize success
  type: auth-state-change           # one of the taxonomy below
  signal: "authenticated response (auth token / 200 on a protected route) without valid creds"
  detect: {token_in_body: true, status_in: [200]}   # structured, oracle-type-specific hints
severity: high
impact_class: true                  # a "converter" (RCE/CVE/ATO/authz/leak) — depth-prioritized
waf_bypass: false
chaining: []                        # ids of techniques this enables or depends on
sources:                            # attribution only; NO verbatim copyrighted text
  - {corpus: payloadsallthethings, ref: "SQL Injection/README.md"}
  - {corpus: juiceshop-technique, ref: "login-bypass category"}
```

**Oracle taxonomy (closed enum, the generic "recognize victory" layer):**
`body-reflection` · `dom-render` · `status-delta` · `auth-state-change` ·
`timing-blind` · `oob-interaction` · `error-leak` · `data-exfil-match` ·
`content-diff`. Each type has a documented `detect` shape. This enum is the single
source for both the hunt-prompt oracle line and the validator's pass/fail check.

## Consumer: `agent/technique_kb.py` (generic)

- `load() -> KB` — parse + schema-validate all YAML at import, cache. Malformed entry
  is skipped + logged, never crashes (same discipline as `payload_forge`).
- `lookup(vuln_class, fingerprint, *, limit) -> list[Technique]` — canonicalize class
  (`normalize_vuln_class`), match `tech_signature` against the fingerprint blob, rank
  (impact_class first, then signature specificity), cap.
- `render_technique_block(techs) -> str` — a prompt block (ALL classes, incl. idor /
  auth-bypass which are NOT in PAYLOAD_CLASSES) listing injection point + oracle, so the
  hunter knows what to try and what proves it.
- `seed_payloads(vuln_class, fingerprint) -> list[dict]` — base scenarios (payload +
  injection_point + oracle) for `payload_forge` to merge into its `base` BEFORE the LLM
  call, so forge is grounded even on a cache-miss / empty-LLM.

**Wiring points (generic, minimal):**
1. `payload_forge.forge()` — merge `technique_kb.seed_payloads(vc, fp)` into `base`
   (deterministic floor), still gate+mutate+scope the merged set. Scenarios carry
   `oracle`. Degrades to today's behavior if KB empty.
2. Hunt-prompt builder (`orchestrator`/`dispatch`) — prepend
   `render_technique_block(lookup(vc, fp))` for the lead's class, for ALL classes.
3. Routing (`tool_playbook` / `routing_gate`) — a lead whose class ∈ deterministic-drive
   set forces its `VULN_CLASS_TOOLS` tool to actually run (only EXPOSED tools), instead
   of only suggesting it. The KB oracle feeds the run's success check.
4. Validate / 7-Q gate — the KB `oracle` becomes an EVIDENCE line the gate checks.
5. RAG — a new `technique-kb` corpus in `rag/ingest.py` (`meta_from_frontmatter`
   source tag `technique-kb`), chunked per entry, so free-text hunts can retrieve it.

## DOM-XSS oracle (generic capability)

New generic oracle (`oracle.type: dom-render`): when class ∈ {xss, dom-xss} and the
fingerprint shows a client-rendered SPA, drive chrome (already in `VULN_CLASS_TOOLS`
and `EXPOSED`): inject the marker via the reflected param / stored field, then assert
**rendered-DOM contains the executing marker** (or a dialog/console-exec fired) — not
just server-body reflection. Wire as a new branch in the XSS confirmation path
(`xss_probe` / orchestrator XSS verdict). Generic: fixes DOM-XSS on any SPA, not JS.

## Build swarm (quarantined tooling: `tools/technique_kb/`)

Orchestrated by parallel `Agent` subagents (user opted in to parallel agents):

- **Miners (parallel, one per source):**
  - `payloadsallthethings` — clone/parse markdown → candidate JSON per class.
  - `in-repo` — mine `knowledge-base/bugbountydaily/` (619) + `skills/` (66) for
    technique+payload+oracle triples.
  - `juiceshop-technique` — fetch `data/static/challenges.yml` + `/api/Challenges` +
    (read, not copy) the companion-guide solution → extract the **generic technique
    class** behind each challenge → map to `vuln_class`. Output is a generic technique,
    never "challenge X → do Y".
  - `web-discover` — WebSearch/WebFetch other educational corpora (nuclei-templates
    payloads, SecLists fuzzing, public writeups), extract generic techniques.
- **Merger (deterministic, `tools/technique_kb/merge.py`):** dedup by
  `(vuln_class, normalized-payload-set, oracle.type)`, canonicalize class, enforce
  schema, write `knowledge-base/technique-kb/`.
- **Validators (parallel):** for each candidate whose class is reachable on Juice Shop,
  fire the payload at the matching local endpoint, evaluate the typed oracle, annotate
  `validated: {fired: bool, oracle_ok: bool, at: <iso>}`. Bounded: per-payload
  wall-clock cap + total budget. Local owned target only.

The swarm is **re-runnable** and its output (the KB) is committed; the swarm itself is
infra, not shipped pipeline.

## Tests (generalist, Tier-A $0 mock — `agent/tests/` + `eval/tests/`)

Every invariant below is a regression test that runs with no network and no tokens:

1. **Schema** — every KB entry validates: `vuln_class` ∈ canonical, `oracle.type` ∈
   taxonomy, ≥1 payload, `detect` shape matches oracle type.
2. **Class coverage** — every `PAYLOAD_CLASSES` member + every converter (idor,
   auth-bypass, info-disclosure) has ≥1 KB entry with an oracle.
3. **`seed_payloads`** — for a class with a KB entry, returns ≥1 scenario carrying a
   typed oracle; unknown class → `[]` (never raises).
4. **`payload_forge` grounding** — with a fake provider returning nothing (empty LLM),
   `forge()` for a KB-covered class still returns ≥1 KB-seeded scenario with an oracle
   (proves the deterministic floor).
5. **Routing determinism** — a lead of class X with a deterministic-drive mapping yields
   a forced tool-run plan naming the correct EXPOSED tool; blank/editorialized class is
   coerced first (no blank reaches routing).
6. **DOM-XSS oracle** — unit test with a mock chrome backend: executing-marker in
   rendered DOM → pass; escaped/absent → fail.
7. **No-leak guard** — a test greps `agent/` for challenge-name / target-identity
   literals from a denylist (enforces the anti-goal mechanically).
8. **KB↔JuiceShop coverage metric** (informational, in `eval/`): every challenge
   category maps to ≥1 generic KB technique; asserts a coverage threshold, NOT answers.

## Phasing (MVP → full)

- **P0 — skeleton:** schema + `technique_kb.py` loader + 2–3 hand-written seed entries
  + tests 1,3,4. (No swarm yet; proves the consumer contract.)
- **P1 — forge + routing + RAG wiring:** tests 5; `payload_forge` seeding; routing
  determinism; RAG corpus. Degrade-safe everywhere.
- **P2 — DOM-XSS oracle:** test 6; chrome-driven render check.
- **P3 — build swarm:** miners + merger + validators populate the full KB; tests 2,7,8.
- **P4 — measure:** one same-sha eval run vs the 19.2% baseline; record delta; the
  regression suite is the durable win regardless of the single-run number.

## Left to the builder

- Exact `tech_signature` matching heuristic (token overlap vs weighted) — builder's
  call; must be deterministic and tested.
- Whether routing "force-run" is a new field on the existing hunt plan or a small new
  planner — builder's call; must not touch the MCP EXPOSED allowlist.
- Per-oracle `detect` schemas — builder defines each as it builds P0 entries.
- Dedup normalization details in the merger.

## Open calls settled as defaults (override if wrong)

- KB format = per-entry YAML, dual-consumed (forge + RAG), NOT the per-target
  payload-cache.
- Converters outside PAYLOAD_CLASSES (idor/auth-bypass/info-disclosure) are served via
  the hunt-prompt TECHNIQUE block + routing + oracle, not via `payload_forge` (which
  stays PAYLOAD_CLASSES-only).
- Scope includes WAF-bypass (a `waf_bypass` flag + mutation ops), OOB/SSRF
  (`oob-interaction` oracle), and multi-step chaining (`chaining` field).

## Review Resolutions (builder-check 2026-10-19 — these OVERRIDE the text above)

A fresh builder-check surfaced 7 real questions. All settled here as builder calls.
#R2 narrows scope — flagged to the human.

**R1 — Oracle vocabulary clash (was: highest risk).** `payload_forge.validate_scenarios`
requires `oracle.expect` (non-empty str) and only accepts
`_ORACLE_TYPES = {reflect, timing, callback, error, diff}`; anything else is rewritten
to `diff` and a missing `expect` drops the scenario. The KB's 9-value
`type`/`signal`/`detect` oracle would be stripped the instant a seed enters `forge`.
**Resolution:** do NOT change forge's shipped oracle contract or its on-disk cache.
`technique_kb.seed_payloads()` emits scenarios that satisfy forge
(`oracle.expect = <KB signal>`, `oracle.type` mapped via a shim:
`body-reflection→reflect`, `timing-blind→timing`, `oob-interaction→callback`,
`error-leak→error`, and `dom-render|auth-state-change|status-delta|data-exfil-match|content-diff→diff`)
AND carry the full typed oracle untouched under a separate `kb_oracle` key. `render_block`
/ the hunt-prompt TECHNIQUE block / the 7-Q gate read `kb_oracle`; forge's own gate reads
`oracle`. Test 4 asserts the surviving scenario carries a non-empty `kb_oracle`.

**R2 — Deterministic "force-run" has no hunt-loop seam → DESCOPED (scope change, flagged).**
EXPOSED scanners fire only when the LLM hunt agent calls them over MCP inside
`_hunt_one_lead`; the only deterministic `run_tool` seam serves strix/recon, not the hunt
wave. Building a deterministic mid-hunt execution+result subsystem is large AND the peer
branch `feat/lead-quality-scanner-drive` is already building exactly that in
`recon_dispatch.py`. **Resolution:** this project does NOT build deterministic force-run
execution. It closes the *knowledge half* of gap 2 — the TECHNIQUE block explicitly tells
the agent which EXPOSED tool to run for the lead's class and what oracle proves success —
and defers the *execution half* to lead-quality. Gap 2 is NOT claimed fully closed here.
Test 5 is therefore a pure mapping/plan test (correct EXPOSED tool named per class, blank
class coerced first), not an execution test.

**R3 — DOM-XSS oracle vs MCP-only chrome.** No in-process CDP client exists;
`xss_probe` is fully in-process via a `send_fn` seam; chrome is `mcp__chrome__*`
(agent-only) and carries known egress/loopback/orphan hazards. **Resolution:** add an
injectable `dom_oracle_fn(url, marker) -> bool | None` seam mirroring `send_fn`. The
deterministic part is the assertion over a captured rendered-DOM snapshot (does it contain
the executing marker / did a dialog fire). The backend is injected: a fake in tests
(test 6), and in real runs the agent's chrome-MCP snapshot (or a thin CDP client if one
lands) feeds it; `None` = unknown (no backend) and never a false confirm. This keeps the
assertion deterministic and architecture-honest without a new always-on browser client.

**R4 — Authoritative drive-set.** The recommend-set =
`{t for tools in VULN_CLASS_TOOLS.values() for t in tools} ∩ EXPOSED − human-run-only`
(excludes x8/wpscan [not shipped], chrome [MCP], fuxploider/multipart-mutator/h1-race
[human-run]). Because execution is descoped (R2), this governs only which tool the KB/prompt
*recommends*; param plumbing is lead-quality's concern. Test 5 asserts no unreachable /
human-only tool is ever recommended for auto-use.

**R5 — KB merge vs forge cache + `PAYLOAD_CLASSES` early-return.** `forge()` early-returns
`[]` for `vc ∉ PAYLOAD_CLASSES` and has a cache-hit branch that skips the LLM; a stale
pre-KB cache could suppress the floor. **Resolution:** compute `seeds` once near the top;
union them into the final allowed set AFTER both the cache-hit and cache-miss branches
produce their scenarios, before the final renumber — so the deterministic floor holds on
every path and cache staleness cannot suppress it. Seeds are NOT written to the cache
(`cache_put` stores only LLM-forged base); seeds are cheap to recompute and stay out of the
distrusted-cache re-validation. The `vc ∉ PAYLOAD_CLASSES` early-return is unchanged —
those classes (idor/auth-bypass/info-disclosure) are served via the hunt-prompt TECHNIQUE
block + `lookup`, never through `forge`.

**R6 — `lookup` match inputs (canonical contract).** `lookup(vuln_class, fingerprint, *,
lead=None, limit)`: `tech_signature.backend` matches against
`tool_playbook._fp_blob(fingerprint)` (the richer blob); `tech_signature.surface` matches
against the LEAD blob = lowercased join of `lead` fields `url|path|param|title|note`. Both
blobs built by named helpers in `technique_kb.py`; match heuristic (token overlap) is
deterministic + tested.

**R7 — No-leak denylist is CURATED** (a literal list of Juice Shop challenge names +
target identities in the test file), never derived from `challenges.yml` — avoids
false-positives on legitimate vocab already in `vuln_catalog`/`tool_playbook`.

**R8 — KB storage is TRACKED, not the gitignored corpus.** `.gitignore` only ignores the
bulky generated subpaths (`knowledge-base/bugbountydaily/posts/`, `watchstack-cve/posts/`,
`_index.json`, …), NOT `knowledge-base/` wholesale. `knowledge-base/technique-kb/` is a
new, committed, hand/swarm-authored corpus (verified `git check-ignore` = not ignored),
distinct from the rebuildable scraped corpora. It IS edited/generated and checked in.

**Status: APPROVED (self-review).** Core value (KB + typed oracle + forge grounding +
DOM-XSS oracle seam + generalist regression suite) is intact and non-conflicting with peer
branches after R2's descope.
```
