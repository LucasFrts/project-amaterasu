# IIV Approach A — Pre-Battery Request-Body Capture Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Make the IIV battery fire live by supplying observed request bodies at battery time — capture POST/PUT/PATCH bodies during the pre-battery anon browser crawl and feed them into the corpus as `capture_rows`, so `RequestRecord.body_shape` is populated before `_phase_battery` runs.

**Architecture:** The crawl already captures request *instances* (`crawl.to_instance` returns `{method,url,headers,body,...}`) via a `detail_fn` that reads `get_network_request` detail; the `body` is empty only because `browser.parse_network_request` extracts URL+headers but not the request body. Fix the parser, then thread the anon-crawl's captured instances into `_build_corpus_items_by_host`'s `harvest_requests(..., capture_rows=...)` call (the param exists; the live call omits it).

**Tech Stack:** Python 3.10, pytest, `agent/browser.py`, `agent/crawl.py`, `agent/orchestrator.py`, `agent/recon_dispatch.py`, `agent/corpus.py`.

**Spec:** `docs/superpowers/specs/2026-11-15-iiv-lead-gen-design.md` ("## Approach-A activation handoff")

## Global Constraints

- **No captured user data survives into a record** — `corpus.from_capture` already keeps only `body_shape` (field→type, never a value). The captured body is used to derive the shape and is not stored raw. Preserve this invariant; the request-body parser feeds `from_capture`, which does the redaction.
- **ROE / privacy** — captured bodies may contain credentials/PII; they must flow only into `body_shape` derivation, never into evidence or logs. `from_capture` + `_vet_headers` already enforce this for headers; the body path must rely on the same `body_shape`-only reduction.
- **Deterministic, injectable** — the capture path and `detail_fn` stay injectable so `--mock` and tests are honest.
- **Gating** — the anon crawl runs only under `--crawl` (`crawl_anon`); approach A therefore activates IIV only with `--crawl`. Acceptable for the juice-shop benchmark (it runs `--crawl`); note it in the eval wiring.


## Backend constraint (found during Task 1, 2026-11-15)

Only **`CDPBackend`** (chrome-devtools) can supply a request body. `AgentBrowserBackend`
(the DEFAULT `--browser-driver agent-browser`) returns URL only — no body, no headers —
because its per-request detail tool blocks and was deliberately dropped to fix the
agent-browser network-tool hang; re-adding it would regress that. lightpanda also has no
body. So **approach A activates only under `--browser-driver chrome-devtools --crawl`**;
the default agent-browser crawl captures no bodies and IIV stays dormant there. Task 3's
juice-shop eval MUST run with `--browser-driver chrome-devtools`. Task 1 fixed the shared
parser + `CDPBackend.get_request`; Task 2 threads CDP-captured instances into the corpus.

## Review Focus

- **A captured body with credentials/PII** — must reduce to `body_shape` only; never stored or logged raw. (Task 1/2 test.)
- **A non-JSON / malformed / huge request body** — parser + `from_capture` must not raise and must fail-open to no-body. (Task 1 test.)
- **An out-of-scope captured request** — must be scope-filtered before entering the corpus (crawl's `in_scope_fn` / harvest gate). (Task 2 test.)
- **No crawl / no bodies captured** — corpus build behaves exactly as today (battery read-only seeds), IIV simply doesn't bind. (Task 2 test.)
- **A method-override header in a captured request** — `from_capture` already refuses these; confirm the new body path doesn't bypass that. (Task 1 test.)

---

### Task 1: Extract the request body in the browser network-detail parser

**Files:**
- Modify: `agent/browser.py` (`parse_network_request` ~line 482, or add `parse_request_body` mirroring `parse_response_body` ~line 519)
- Modify: `agent/browser_backend.py` (the `detail_fn` path, `parse_network_request` call ~line 51) so the returned detail dict carries `body`
- Test: `agent/tests/test_browser.py` (or the existing browser parser test module)

**Interfaces:**
- Produces: a `get_network_request` detail parse that returns `{url, headers, body, resp_body}` where `body` is the `### Request Body` section (or None when absent). `crawl.to_instance` already reads `detail.get("body")`.

- [ ] **Step 1: Write failing tests** — a `get_network_request` detail block containing a `### Request Body` section returns that body; a block with no request body returns None/absent; a malformed block does not raise.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** — add a `### Request Body` section parser mirroring `parse_response_body` (everything after `### Request Body` to the next `### `/EOF); include it in the dict that the `detail_fn` returns, keyed `body`. Keep `resp_body`/`headers` unchanged.
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit.**

---

### Task 2: Thread anon-crawl captured bodies into the corpus as `capture_rows`

**Files:**
- Modify: `agent/orchestrator.py` (`_build_corpus_items_by_host` ~line 2430 — pass `capture_rows` into `harvest_requests`; source them from the anon-crawl capture available at battery time)
- Modify: `agent/crawl.py` / wherever the anon crawl persists its captured instances (confirm the instances with bodies are available to `_build_corpus_items_by_host`)
- Test: `agent/tests/test_corpus.py` + an orchestrator/battery-phase wiring test

**Interfaces:**
- Consumes: Task 1's request `body` on captured instances; `recon_dispatch.harvest_requests(..., capture_rows=...)` (exists); `corpus.from_capture` (exists).
- Produces: at battery time, corpus `RequestRecord`s for crawled write endpoints carry a `body_shape`, so `loader._iv_can_bind` binds IIV templates.

- [ ] **Step 1: Write failing tests** — given a set of captured rows `[{method:POST,url,headers,body:'{"a":1}'}]`, `_build_corpus_items_by_host` (or the harvest it calls) yields a `RequestRecord`/corpus item whose `body_shape` is non-empty; an out-of-scope captured row is dropped; no captured rows → behaves as today (no IIV body_shape, no error). Assert no raw body value survives (only `body_shape` keys/types).
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** — locate where the anon crawl's captured instances (method/url/headers/body) are held at battery time; pass them as `capture_rows=` into both `harvest_requests` calls in `_build_corpus_items_by_host`. If the crawl capture isn't yet surfaced to that point, thread it (persist to the apex dir during crawl, read back at corpus build) — keep it injectable. Scope-filter via the existing harvest gate.
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit.**

---

### Task 3: Live acceptance + tuning (eval)

**Files:**
- Modify (if needed): `eval/run_eval.py` (confirm `--crawl` is on for the IIV arm), `agent/config.py` (only if tuning dictates)
- Test: the eval run itself (Tier B), plus any test that pins a tuning change.

- [ ] **Step 1** — fresh juice-shop eval on this branch with `--crawl` (archive `targets/<apex>/events.jsonl` first — telemetry is wiped at run start). Expect several of the 8 IIV challenges to move `not-seen` → `dispatched`/exploited; the miss report (now fixed) categorizes the rest honestly.
- [ ] **Step 2** — read the result: confirm IIV write scenarios actually fire (battery_minimal_write events), and measure the deferred-tuning items from the spec handoff: `BATTERY_MAX_WRITES_PER_RUN` (=10) and `BATTERY_IIV_MAX_SCENARIOS_PER_ENDPOINT` (=3) vs the real endpoint distribution; the role-echo ceiling on Admin Registration.
- [ ] **Step 3** — apply any tuning the measurement justifies (with a pinning test), re-run, track the scorecard.

## Acceptance

IIV challenges move `not-seen` → `dispatched`/exploited on the juice-shop benchmark with `--crawl`, and `battery_minimal_write` + `invalid-accepted` strong/weak verdicts appear in the run telemetry — i.e. the deterministic IIV battery is no longer dormant. Full `agent/battery/tests agent/tests` suite green.
