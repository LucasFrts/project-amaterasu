# Improper-Input-Validation lead generation — design (2026-11-15)

## Intent & why

The autonomous hunt pipeline emits **no `improper-input-validation` (IIV) lead**,
ever. On the 2026-11-14 juice-shop benchmark (61d3fcf) the honest miss diagnostic
(after the two miss-report fixes on `fix/miss-report-classless-collapse`) shows 17
true recon-gap `not-seen` challenges, dominated by **8 IIV challenges**: Admin
Registration, Empty User Registration, Mint the Honey Pot, Payback Time, Upload
Size, Zero Stars, Missing Encoding, Deluxe Fraud.

Root cause (verified against the run's saved surface,
`targets/localhost/localhost/localhost/state.json`, 245 items): the endpoints are
all present (`/api/Users`, `/api/Feedbacks`, `/api/BasketItems`,
`/rest/deluxe-membership`, `/api/SecurityAnswers`, …) but **none carry the IIV
class** — 145 of 245 surface items are bucketed `generic`, and
`improper-input-validation` is not in `endpoint_matrix.EMITTED_CLASSES` at all, so
the classifier cannot emit it and the battery has no IIV template to bind. The
write endpoints where IIV lives get hunted generically, never with a
boundary/invalid-input lens. This is a **classification + probe gap**, not a recon
gap.

Closing it is the single highest-leverage move on the flat impact rate: it converts
8 currently-invisible challenges into hunted leads with deterministic evidence.

## Goals

- The pipeline produces `improper-input-validation` leads for write endpoints that
  take a body (POST/PUT/PATCH with body params).
- A deterministic battery probe fires bounded invalid-input scenarios and judges
  "server accepted invalid input" with a typed oracle, injected as 7-Q-gate
  evidence — same contract as the existing SSRF/open-redirect/CORS/host-header
  seeds.
- The 8 named juice-shop IIV challenges get a real shot (lead emitted + probed).

## Non-goals

- Full input-validation fuzzing. One bounded attempt per invalid-class per
  endpoint, not a fuzzer. `zero-day-fuzzer` already exists (human-only) for deep fuzz.
- Auto-confirming IIV findings. The battery emits evidence; the 7-Q gate still owns
  promote, as for every other class.
- The 9 non-IIV `not-seen` (misc/crypto/stego/content-discovery) — separate, lower
  ROI, out of scope here.

## Anti-goals (failure even if it "works")

- **Any unbounded or destructive write.** A probe that spams invalid registrations,
  deletes, or floods a real program violates the ROE and is worse than the gap it
  closes.
- A status-only oracle that flags every 2xx as "accepted invalid" (false-positive
  factory). The oracle must contrast an invalid primary against a valid baseline.

## Constraints

1. **ROE minimal-write (operator decision 2026-11-15).** IIV lives on writes.
   Allowed: 1 bounded attempt per invalid-class per endpoint, scope + egress gated,
   DELETE/bulk-create skipped, benign test records tolerated (small footprint).
   Forbidden: fuzzing, destructive verbs, unbounded repeats.
2. **`safety` is currently documentation-only** (`battery/schema.py:65`:
   "documentation only; payload_gate is the real gate") and `payload_gate` filters
   payload *content* (SQL/FS destructive verbs), **not HTTP write methods**. The
   battery has never shipped a write template, so nothing today stops a `method:
   POST/DELETE` template. **This design must make `safety` real for write methods** —
   it is a genuine ROE gap, not just a feature add.
3. **Deterministic-code philosophy.** Classifier rule, template, and oracle are all
   code/declarative — no new auto-LLM phase.
4. **Registry/wiring + canonical-class invariants.** Adding a class touches
   `EMITTED_CLASSES` → `CANONICAL_CLASSES`; the family map and miss-report `_fam`
   must keep treating it sanely. The battery phase-wiring checklist (CLAUDE.md)
   still holds — no new phase token, so the `PHASES` list is untouched.

## Approaches considered

- **A — battery template only.** Add IIV YAML seed(s) + oracle; bind via corpus
  bucket. Deterministic, matches existing seeds. But without the class in
  `EMITTED_CLASSES` the classifier never tags a write endpoint IIV, so the loader
  has nothing to bind the template to — the surface stays `generic`. Incomplete on
  its own.
- **B — classify only.** Teach `endpoint_matrix` to tag write endpoints IIV, hand
  to the LLM hunt with the IIV skill. Cheap, but relies on a nondeterministic hunt
  actually sending boundary inputs; the deterministic probe is the reliable part.
- **C — classify + probe (CHOSEN).** Register the class so the classifier emits it
  AND add the battery template + oracle so the deterministic probe fires on the
  tagged endpoints. Complete: the class becomes visible in surface/triage (so the
  miss diagnostic, LLM hunt, and battery all see it) and the probe guarantees the
  boundary test runs. Operator picked C.

## The decided design

Five seams, in dependency order.

### 1. Register the class — `agent/endpoint_matrix.py`
Add `"improper-input-validation"` to `EMITTED_CLASSES`. This flows into
`vuln_catalog._CANONICAL_CLASSES` automatically (it is `EMITTED_CLASSES | CATALOG`),
so `normalize_vuln_class` stops passing it through as an "unrecognized" token and
`finding_gate.family_of` can place it. Decide its family: it is its own family
(no existing sibling), so `family_of("improper-input-validation")` returns itself —
no `_FAMILY` entry needed, but confirm the miss-report `_fam` and the oracle `_fam`
both leave it standalone (they will, via `family_of`'s passthrough).

### 2. Classifier rule — `agent/endpoint_matrix.py`
Emit `improper-input-validation` as a **suspected/surface class** for an endpoint
that is a *write with a body*: method in {POST, PUT, PATCH} AND the endpoint takes
body params (registration / feedback / basket / rating / membership shapes). This
is additive — the endpoint keeps whatever other classes it already earns (an
endpoint can be both `auth-bypass` and `improper-input-validation`). Builder: place
it alongside the existing class-emission rules; key off method + body-param
presence, not a path allowlist (generic, not juice-shop-specific — see the
"generic over juice-shop" project rule).

### 3. Battery templates — `agent/battery/templates/improper-input-validation/*.yaml`
New template dir, one YAML per invalid-class. Each declares `vuln_class:
improper-input-validation`, `match.class_profile: ["improper-input-validation"]`
(binds to the corpus bucket from step 2), a `send` with `method: POST`,
`inject_at: body`, `content_type: application/json`, and `safety: minimal-write`.
The invalid-input families (one template each, bounded set):
- **negative/zero number** — a quantity/amount/rating field set to `-1` / `0`
  (Payback Time, Zero Stars).
- **empty required field** — a required string blanked (Empty User Registration).
- **privileged extra field** — inject `role: admin` / `isAdmin: true` (Admin
  Registration).
- **oversized value** — a string past a sane bound (Upload Size / Missing Encoding
  family; builder picks the bound).
The `send.payload` carries a valid base body with the one invalid mutation; the
valid base is the baseline (step 4).

### 4. Oracle — `agent/battery/oracle.py`, new `type: invalid-accepted`
Reuse the existing baseline/primary mechanism (add `invalid-accepted` to
`_NEEDS_BASELINE`). Baseline = the request with a **valid** body (expect the server
to accept → 2xx/created). Primary = the **invalid** mutation. Verdict:
- `strong` when baseline succeeds (2xx) **and** primary also succeeds (2xx /
  persisted / echoes the invalid value) — the server accepted invalid input.
- `none` when primary is rejected (4xx) — correct validation, no finding.
This contrast is what prevents the status-only false-positive factory (anti-goal).
Builder: define "succeeds" against the baseline's own status family, not a hardcoded
200.

### 5. Make `safety` real for writes — `agent/battery/executor.py` (+ `payload_gate`)
Add a write-safety gate ahead of the send, since `safety` is doc-only today:
- A scenario whose `send.method` is a write verb is **denied unless** its template
  declares `safety: minimal-write` (a `read-only` template may never POST).
- `minimal-write` scenarios: bound to **1 per (endpoint, template)**, DELETE/bulk
  verbs denied outright, scope + egress gates applied as for every send, and an
  audit event emitted (same spirit as the aggressive-arsenal justification/audit
  requirement). A per-run cap on total minimal-write sends.
- This gate is deterministic and fail-closed: unknown method or missing `safety` →
  denied.

### Evidence into the 7-Q gate
A `strong` `invalid-accepted` verdict lands as battery evidence exactly as the
existing seeds do (`orchestrator.py` battery→7-Q-gate injection) — no new wiring,
the IIV scenario flows through the same `_battery_brief` / evidence path.

## What's left to the builder

- Exact classifier predicate for "write with a body" in `endpoint_matrix` (method
  set + how body-param presence is detected in the surface/corpus item shape).
- The invalid base bodies per template and the oversize bound.
- The precise "succeeds" predicate in the `invalid-accepted` oracle (status family
  + optional persisted-echo confirm).
- The minimal-write per-run cap number and the audit event shape.
- Whether `payload_gate` or `executor` is the cleaner home for the method gate
  (both are on the send path; pick one, keep it fail-closed).

## Validation plan

1. **Unit/TDD** — classifier emits IIV for a POST-with-body endpoint; loader binds
   the IIV template; oracle returns `strong` on valid-accept + invalid-accept and
   `none` on invalid-reject; write-safety gate denies a `read-only` POST and a
   DELETE, allows a bounded `minimal-write` POST. Full `agent/` + `battery/` +
   `eval/` suites green.
- 2. **Offline miss re-score** — not runnable (needs a fresh run; the probe changes
     traffic), so:
3. **Fresh juice-shop eval** on the branch — expect several of the 8 IIV challenges
   to move from `not-seen` to `dispatched`/exploited and the impact rate to rise
   above 29%. The run is the acceptance gate (per the eval-harness convention);
   archive `events.jsonl` first (telemetry is wiped at run start).

## Builder-check resolutions (2026-11-15)

A builder-check pass surfaced four gaps; resolved as follows (amends the seams
above).

- **Valid baseline body (was make-or-break).** The surface carries no body schema,
  so a generic template cannot know an endpoint's required fields. Resolved by
  reusing the existing captured-body path: `corpus.py` already rebuilds a captured
  body for `inject_at: body` battery scenarios (`_body_shape_for`, the same path
  the current sqli/nosqli-on-body seeds use). The IIV probe binds **only to
  endpoints where a request body was observed** in the corpus; baseline = the
  corpus-rebuilt observed body, primary = that body with the one invalid mutation.
  No new upstream piece, no LLM. Endpoints with no observed body simply get no IIV
  probe (cannot validate input never seen submitted) — acceptable.
- **Two bodies in one `Send`.** Because baseline is the corpus-rebuilt observed
  body and primary is its mutation, both derive from the same captured body — the
  mutation is applied by the template's `send`, the unmutated rebuild is the
  baseline. Builder: the `invalid-accepted` oracle takes the corpus body as
  baseline and the mutated send as primary; extend the `Send`/baseline contract
  minimally if needed, keep the registry-identity/template-loader invariants.
- **Skill-dir filter (`endpoint_matrix.py:217`).** A class with no skill dir is
  dropped before it reaches the surface, and there is no `improper-input-validation`
  skill. **New required seam (1b):** add an `improper-input-validation` skill dir
  (`arsenal/skills/improper-input-validation/SKILL.md`, a real hunt skill for the
  class), so `skill_dir_for("improper-input-validation")` resolves and IIV leads
  survive the filter. (Aliasing to `business-logic` was the alternative; a real
  skill makes the class first-class and keeps the IIV hunt lens distinct.)
- **4-class cap (`MATRIX_CLASSES_PER_ENDPOINT`, operator decision).** Dense write
  endpoints already emit ~4 classes, so an additive IIV lead is structurally sliced
  off exactly where it is needed. Resolved: **raise the per-endpoint cap to 5 for
  write-with-body endpoints only** (others stay 4). Builder: make the cap a function
  of the endpoint (write+body ⇒ 5), not a global bump; no existing class is
  displaced on those endpoints.
- **DELETE/bulk exclusion.** Excluded at **classify** time (step 2 predicate), not
  only at probe time — so IIV is never emitted for a DELETE/bulk endpoint and never
  consumes a cap slot it cannot probe (keeps the miss diagnostic honest).

## Risks

- **Write-safety is the whole risk surface.** The probe sends real POSTs. The gate
  (step 5) is the control; it must be fail-closed and tested before any run touches
  a non-throwaway target. Juice-shop is disposable; a real program needs the
  bounded/audited path proven first.
- A noisy `invalid-accepted` oracle could inflate candidates; the baseline contrast
  plus the 7-Q gate are the two backstops.

## Review resolution — Wave-1 adjudication (2026-11-15)

Four opus lenses on the T1/T4/T5 diff proved the T3/T4/T5 decomposition split one
coupled mechanism, and that the write gate shipped with ROE holes. T1 landed clean.
The resolved contract, binding on the fix loop and on T3:

**The `invalid-accepted` mechanism (executor + oracle), per matched endpoint+template.**
PREFERRED (security-lens option a — costs zero extra writes): the **baseline is the
corpus-recorded valid response** (the status/body already observed for this endpoint,
which is how the body shape is known) — fed to the oracle as `baseline`, NOT re-sent.
Then the probe sends only:
1. **invalid-primary write** — the corpus-rebuilt valid body + one invalid mutation
   (the single sanctioned minimal-write).
2. **confirm GET** — a read re-fetching the resource (reads pass the gate freely).
The fix loop MUST verify the corpus actually carries the observed valid-response
status (check `corpus.py`); if it does, use option (a) — 1 write + 1 read. If it does
NOT, fall back to option (b): send a valid-baseline write too (the corpus-rebuilt body,
carried distinctly from the mutation, not `_inject(sc, None)` which is an empty body) —
a sanctioned write-PAIR (2 writes) counted against the cap below. Either way the
Scenario needs the valid base body to form the mutation.
- **Oracle `strong` iff:** baseline accepted (2xx) AND invalid-primary accepted (2xx)
  AND the injected invalid value is **observable as persisted/echoed** in the
  confirm-GET (or primary) body. **Status-only is never `strong`** (≤ `weak`) — a
  GraphQL/always-200 endpoint, or `200 {"success":false}`, must not score `strong`
  (bug-hunter + security lenses). Evidence must distinguish `baseline is None` (no
  contrast available) from `baseline present but non-2xx`.
- Counts as **one sanctioned write (option a) or write-pair (option b) + 1 read** per
  (canonical-endpoint, template), under the global write cap below.

**Write-safety gate requirements (all fail-closed):**
- **Per-run write cap** — `BATTERY_MAX_WRITES_PER_RUN` (small constant in config),
  counted independently of `max_scenarios`; refuse `minimal-write-run-cap` past it.
- **Bound key = canonical endpoint** — scheme+host+path, query stripped, trailing
  slash collapsed — + template_id (raw-URL variants must not each earn a write).
- **Method-override scan** — inspect effective headers (`X-HTTP-Method-Override`,
  `X-Method-Override`, `X-HTTP-Method`) and body `_method`; a non-read-safe override
  on a GET routes through the write gate or is stripped; unknown override → deny.
- **Non-string method** → `str()`-coerce then deny, never crash the phase.
- **Order** — `write_sent.add` + audit emit happen AFTER scope/payload gates pass,
  immediately before the real send (no phantom-write audit, no slot burned on a
  scope-refused send).
- **Audit wired live** — thread `elog` through `orchestrator._run_battery` →
  `battery_run` so `battery_minimal_write` actually fires in a real run.

## Adjudication — Wave-1 re-review (2026-11-15, fix-loop cap reached)

Three opus re-review lenses on the fix loop found: the write-gate is sound except
two holes the fix itself introduced/exposed; and the oracle `strong`-path is a
false-positive factory that cannot be made correct in Wave-1 isolation (every
failure traces to the missing T3 template/marker/`base_body` contract). Ruling:

**A. Harden the write gate airtight (Wave-1 fix loop 2):**
- **base_body override escape (CRITICAL)** — the gate scanned only the primary
  `payload`; the baseline leg sends `base_body`, so a `_method:DELETE` in `base_body`
  reached the wire ungated. Gate EVERY write leg's effective `(method, headers, body)`
  immediately before ITS send, not the primary once.
- **per-host vs run-wide cap (IMPORTANT)** — `writes_used` resets per `run()` (one per
  host) → `10×N` writes run-wide. Thread ONE shared write ledger across hosts in
  `_battery_phase` so `BATTERY_MAX_WRITES_PER_RUN` is genuinely run-wide (its docstring
  already claims this).
- **canonical key (MINOR)** — lowercase host, drop default port + userinfo.
- **baseline-leg refusal (MINOR)** — if the baseline write is refused, append a
  refused result and `continue` before the primary; don't fire the invalid write with
  no valid contrast, don't over-count/over-audit.
- **audit after send (MINOR)** — emit `battery_minimal_write` / increment `writes_used`
  only after a non-refused `_timed_send`.

**B. Oracle is WEAK-ONLY in Wave-1.** Remove the substring-`marker`-in-body `strong`
path entirely (both the collection-GET persistence and the primary-echo fallback):
all three lenses proved it mints false `strong` on mass-assignment/common-value
markers and on 2xx validation-rejections that reflect the input. In Wave-1,
`invalid-accepted` returns at most **`weak`** (baseline 2xx AND primary 2xx, no
deterministic persistence proof) — a warm lead routed to the hunter, never 7-Q-gate
EVIDENCE. Keep the baseline/status/`no-baseline-contrast` logic. `none` otherwise.

**C. The deterministic `strong` persistence proof moves into a MERGED Task 3**
(templates + loader + oracle strong-path together), where it is buildable and
testable. T3 must deliver:
- **record-targeting confirm-GET** — parse the created resource id/`Location` from the
  primary POST response and `GET <collection>/<id>`; if no id is recoverable, skip the
  confirm (do NOT fall back to a collection GET — that caused the mass-assignment false
  positive).
- **structural persistence match** — parse the confirm-GET body as JSON and require the
  injected `field == value` on the fetched record, not a raw substring; AND require the
  value to be ABSENT from the baseline (rules out "it was already there").
- **marker contract** — the loader binds the oracle marker to the injected invalid
  value's distinctive string form; a template whose invalid value is non-distinctive
  (`0`, `-1`, `admin`, empty) must carry a canary/boundary that makes persistence
  observable, or rely on the structural `field==value` match instead of substring.
- **empty/relationship IIV** — empty-required-field and password-mismatch shapes have no
  single markerable value; prove via the record's field being empty/mismatched vs the
  baseline, not `"" in body` (`if marker:` is falsy on `""`).
- only THEN may `invalid-accepted` return `strong`, gated on the confirm-GET record
  match (never primary-echo alone).

## Approach-A activation handoff (2026-11-15)

The 5-task IIV plan is landed but the battery is DORMANT: no endpoint carries an
observed `body_shape` at battery time (corpus build runs inside `_phase_battery`,
before crawl/auth_hunt capture bodies — `corpus.py` R8). Approach A (operator-chosen)
activates it. Scope for the approach-A wave:

1. **Request-body capture.** `agent/browser.py:parse_network_request` extracts URL +
   headers + the RESPONSE body, NOT the request POST body. Add parsing of the
   `### Request Body` section of a `get_network_request` detail block.
2. **Capture in the pre-battery anon crawl.** During the recon anon browser crawl
   (`crawl_anon`/`seed_surface`, runs before battery), for each POST/PUT/PATCH XHR,
   fetch its detail + request body and build capture rows in `from_capture` shape.
3. **Feed `capture_rows`.** `_build_corpus_items_by_host` (orchestrator ~2430) must pass
   those rows into `harvest_requests(..., capture_rows=...)` so `RequestRecord.body_shape`
   is populated at battery time. (The param already exists; the live call omits it.)
4. **Validate live (acceptance):** fresh juice-shop eval — expect several of the 8 IIV
   challenges to move not-seen → dispatched/exploited; archive events.jsonl first.
   Measure + tune these, which were deliberately deferred as target-dependent:
   - `BATTERY_MAX_WRITES_PER_RUN` (=10) and `BATTERY_IIV_MAX_SCENARIOS_PER_ENDPOINT`
     (=3) sizing vs the real endpoint distribution.
   - the role-echo ceiling: Admin Registration caps at `weak` if `GET /api/Users/{id}`
     scrubs `role` from its body (structural, not a bug) — decide if a secondary oracle
     is warranted.
   - `rank_scenarios` endpoint-major ordering only holds for corpus-sourced endpoints
     today; revisit if a mined-endpoint source starts carrying `body_shape`.

## Approach A DEAD-END + pivot to approach B (2026-11-15)

Approach A (capture bodies in the pre-battery anon crawl) was built (Task 1 landed;
Task 2 reverted) and reviewed by 3 lenses — verdict: **0 of 8**, structural, not a
fixable bug:
- All 8 IIV targets are collection create-POSTs (no `:id`); `crawl.to_instance`'s
  `is_object_scoped` gate (built for IDOR replay) drops them. (Fixable: an
  `is_write_with_body` branch.)
- **The ceiling:** the pre-battery anon crawl driver has only navigate/click — **no
  `fill`/`type`**. Registration/feedback/deluxe need typed, client-validated form input
  to fire their POSTs; a click-only crawl physically cannot trigger them. The only
  driver with `fill()` is `explore_bot`/`perceive_think_act`, which runs AFTER battery.
- Privacy: the crawl→battery disk hand-off persisted raw request+response bodies
  (passwords/JWT) verbatim — must reduce to `body_shape` at persist time.

**Kept:** `agent/browser.parse_request_body` + `CDPBackend.get_request` body (Task 1,
committed) — source-agnostic, reused by approach B.

**Approach B (operator-chosen pivot) — design seed:**
`explore_bot` (`agent/explore_bot.py` on `agent/perceive_think_act.py`) already drives a
create→view→edit flow with `fill()` + form submit, so it DOES fire the IIV POSTs. Wire:
1. **Capture** — instrument `perceive_think_act`/`explore_bot` to observe the request
   bodies of the POSTs its actions fire (via `CDPBackend.get_request` after an act;
   requires explore_bot on the chrome-devtools backend — same backend constraint as A).
2. **Persist as shape** — reduce to `body_shape` at persist (privacy), reuse A2's
   corpus plumbing pattern (`capture_rows` → `harvest_requests` → `from_capture`), fixing
   the `is_object_scoped` gate so collection POSTs aren't dropped.
3. **Post-explore_bot IIV battery pass** — run the body-dependent IIV battery AFTER
   explore_bot (a second, body-aware battery invocation, or an explore_bot→IIV hook),
   since the normal battery (phase 4) precedes explore_bot (phase 5).
**Open design questions (for approach B's brainstorm):** does the cheap qwen explore_bot
reliably trigger the 8 IIV POSTs? second battery pass vs phase reorder? the ROE of
explore_bot's existing create flows (already live) vs the IIV write-pair. Approach B is
its own brainstorm→plan→ship sub-project; the IIV MECHANISM (T1/T2/Wave-1/T3) is complete
and committed and does not change.
