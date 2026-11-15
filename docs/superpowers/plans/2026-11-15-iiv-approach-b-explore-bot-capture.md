# IIV Approach B — explore_bot Body Capture + Post-explore_bot IIV Battery Pass

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Activate the (dormant) IIV battery by capturing real request bodies from `explore_bot`'s create→view→edit flow (the one driver that submits forms), reducing them to `body_shape`, feeding the corpus, and running a body-dependent IIV-only battery pass AFTER explore_bot.

**Architecture:** Approach A proved the anon crawl can't submit the forms that fire the 8 IIV POSTs (no `fill`; 0/8). `explore_bot` (on `perceive_think_act`) DOES — it fills + submits create flows with model-generated fake values. Capture the request bodies of its `submit` POSTs via `CDPBackend.get_request` (A1's parser, committed), reduce to `body_shape` at persist (no raw credentials on disk), feed via the `capture_rows → from_capture` path, and run an IIV-only battery pass after the explore_bot phase (not a reorder of the main battery at phase 4).

**Tech Stack:** Python 3.10, pytest, `agent/explore_bot.py`, `agent/perceive_think_act.py`, `agent/crawl.py`, `agent/corpus.py`, `agent/orchestrator.py`, `agent/battery/`.

**Spec:** `docs/superpowers/specs/2026-11-15-iiv-lead-gen-design.md` ("## Approach A DEAD-END + pivot to approach B").

## Global Constraints

- **CDP backend required** — only `CDPBackend.get_request` carries a body; explore_bot must run on `--browser-driver chrome-devtools` for capture. agent-browser (default) degrades to no capture (IIV stays dormant), no crash.
- **No raw body at rest (approach-A privacy finding)** — reduce the captured body to `body_shape` (via `corpus._body_shape_for`) AT CAPTURE/persist time; never write a raw request/response body to disk. The privacy test must read the persisted file off disk and assert no raw value.
- **ROE** — explore_bot's create flows already run live (fake values, advisory). The IIV write-pair stays under the Wave-1 write-safety gate + `BATTERY_MAX_WRITES_PER_RUN`. No new uncapped writes.
- **Deterministic/injectable** — capture `detail_fn`/backend stays injectable; `--mock` offline.

## Review Focus

- **Collection create-POST must be captured** — `crawl.to_instance`'s `is_object_scoped` gate drops no-`:id` POSTs (the IIV targets); the capture path must use an `is_write_with_body` criterion instead. (Task 2 test.)
- **A captured body with credentials** — reduces to `body_shape` at persist; no raw value on disk. (Task 1 test, disk-read assertion.)
- **agent-browser / no CDP** — capture no-ops, IIV dormant, no crash. (Task 1 test.)
- **explore_bot fires 0 usable POSTs** — the second battery pass finds no IIV body_shape → runs nothing, emits an honest "0 bodies captured" signal, doesn't error. (Task 3 test.)
- **Second pass double-writes** — the post-explore_bot IIV pass shares the run-wide `WriteLedger` with the main battery so the 10-write cap is run-wide, not per-pass. (Task 3 test.)

---

### Task 1: Capture explore_bot submit bodies as body_shape

**Files:**
- Modify: `agent/explore_bot.py` (after a `submit` action, capture the fired POST's body) and/or `agent/perceive_think_act.py` (expose the acted request's reqid)
- Modify: `agent/corpus.py` only if a shared `_body_shape_for`-at-capture helper is cleaner
- Test: `agent/tests/test_explore_bot.py`

**Interfaces:**
- Consumes: `CDPBackend.get_request` (A1, returns `{url,headers,body}`); `corpus._body_shape_for`.
- Produces: per explore_bot submit, a capture row `{method, url, headers, body_shape}` (SHAPE, not raw body) persisted to `targets/<apex>/replay/explore/<host>.jsonl` (per-host, no clobber).

- [ ] **Step 1: Write failing tests** — after a simulated `submit` whose network shows `POST /api/Users {email,password}`, a capture row with `body_shape={"email":"str","password":"str"}` is persisted; the persisted file (read off disk) contains NO raw value (`password` value absent); agent-browser backend (no body) persists nothing / no crash.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** — after `run_loop`/`_act` executes a `submit`, locate the fired POST request (observe_network since the act → the POST to the acted endpoint), call `backend.get_request(reqid)` for its body, reduce to `body_shape` via `corpus._body_shape_for(content_type, body)`, persist a per-host capture row. Keep `detail_fn`/backend injectable; fail-open (no body → skip).
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit.**

---

### Task 2: Feed explore-captured body_shape rows into an IIV corpus (fix the scope gate)

**Files:**
- Modify: `agent/orchestrator.py` (read `replay/explore/*.jsonl` → build corpus items for the second IIV pass), `agent/crawl.py` (`to_instance`/`is_object_scoped` — add an `is_write_with_body` branch so collection POSTs aren't dropped) OR a dedicated capture harvester
- Test: `agent/tests/test_corpus.py` / a wiring test

**Interfaces:**
- Consumes: Task 1's persisted `body_shape` rows; `recon_dispatch.harvest_requests(capture_rows=...)` + `corpus.from_capture`.
- Produces: corpus `RequestRecord`s for the explore-captured write endpoints carrying `body_shape`, so `loader._iv_can_bind` binds IIV templates — INCLUDING collection create-POSTs.

- [ ] **Step 1: Write failing tests** — an explore capture row for `POST /api/Feedbacks` (collection, no `:id`) yields a corpus item with non-empty `body_shape` (today `is_object_scoped` drops it → this fails first); scope re-checked at consumption; no rows → unchanged.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** — add an `is_write_with_body(ep)` criterion (method in {POST,PUT,PATCH}, non-bulk; mirror `endpoint_matrix._is_write_with_body`) as an OR-branch so IIV capture isn't gated by `is_object_scoped` (keep that gate for IDOR-replay instances). Thread the explore rows as `capture_rows` into the IIV corpus build for Task 3.
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit.**

---

### Task 3: Post-explore_bot IIV-only battery pass

**Files:**
- Modify: `agent/orchestrator.py` (a body-dependent IIV battery pass after the `explore_bot` phase — reuse `_phase_battery`'s assemble/executor machinery, filtered to IIV templates, on the Task-2 corpus; share the run-wide `WriteLedger`)
- Test: `agent/tests/test_battery_phase.py` / orchestrator phase test

**Interfaces:**
- Consumes: Task 2's IIV corpus (body_shape-carrying); the battery `assemble`/`run` + the committed IIV templates/oracle; the run-wide `WriteLedger`.
- Produces: IIV `invalid-accepted` verdicts (weak/strong) injected into the 7-Q gate, from endpoints explore_bot actually exercised.

- [ ] **Step 1: Write failing tests** — after the explore_bot phase with captured IIV bodies, the IIV battery pass fires `invalid-accepted` scenarios and emits verdicts; with NO captured bodies it runs nothing + emits an honest "0 IIV bodies" signal (no error); its writes draw on the SAME run-wide ledger as the main battery (cap is run-wide).
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** — add the post-explore_bot IIV pass: build the IIV corpus from Task-2 rows, assemble IIV-only scenarios, run through the existing executor with the shared `WriteLedger`. Do NOT reorder the main battery (phase 4). Emit a `battery_iiv_bodies` count so a 0-capture run is loud (not silently dormant — the green-but-dead guard).
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit.**

---

### Task 4: Live acceptance + tuning (eval)

- [ ] **Step 1** — eval `run_eval.py`: pass `--browser-driver chrome-devtools` + `--crawl` through to the pipeline (approach-A finding: eval had no browser-driver pass-through). Archive `events.jsonl` first.
- [ ] **Step 2** — fresh juice-shop eval; open with the diagnostic: how many of the 8 IIV endpoints got a captured `body_shape` this run (via `battery_iiv_bodies`). Then measure IIV `invalid-accepted` verdicts + which of the 8 moved not-seen → dispatched/exploited.
- [ ] **Step 3** — tune the deferred knobs against real data (`BATTERY_MAX_WRITES_PER_RUN`=10, `BATTERY_IIV_MAX_SCENARIOS_PER_ENDPOINT`=3, the role-echo ceiling) with pinning tests; re-run; track the scorecard.

## Acceptance

With `--browser-driver chrome-devtools --crawl`, `battery_iiv_bodies > 0` (explore_bot captured real IIV bodies), IIV `invalid-accepted` verdicts appear, and ≥1 of the 8 IIV challenges moves not-seen → dispatched/exploited — i.e. the deterministic IIV battery is live. If `battery_iiv_bodies == 0`, the diagnostic tells us explore_bot's coverage is the next lever (not a silent dormancy). Full suite green.
