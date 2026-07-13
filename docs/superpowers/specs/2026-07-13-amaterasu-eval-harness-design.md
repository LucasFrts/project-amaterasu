# amaterasu eval harness — design

**Date:** 2026-07-13
**Status:** approved for planning
**Sub-project:** #1 of 3 (eval harness → depth/hypothesis engine → token/e2e budget regression)

## Problem

amaterasu has never been validated against a known bug. It produces enormous
mechanical activity with near-zero conversion, and there is no measurement to
tell whether the tool is getting deeper or shallower over time.

Evidence — one stripchat run (`targets/stripchat.com/events.jsonl`, 2026-07-13):

- 2144 tool calls: 745 Burp requests, 206 replays, 143 chrome evaluate-script, 129 shell
- phase fanout `analyst 60 ↔ hunt 60` (the analyst/hunt oscillation), 58 pivots, 6 loop incidents
- **60 hunt verdicts, all reject. 0 findings. ~$2.50.**

By contrast the earlier direct-Claude workflow (`_old/` program folders: playtika,
syfe, 23andme, meesho, gitlab, …) produced real reports that form *mechanism*
hypotheses (e.g. Playtika: predicts probable server code `gr.addEncodedQuery(...)`
→ builds the injection; syfe: OTel missing-auth chained with a hardcoded JS
credential). More discovery, even when dupes/informative.

The felt regression ("shallow, no hypotheses, no attack-to-impact") is real but
**unfalsifiable** without ground-truth targets. This sub-project builds that
measurement. Fixing the depth itself is sub-project #2, gated on this one.

## Goal

An evaluation harness that runs the **real pipeline** against a deliberately
vulnerable app with known bugs, and scores it on a graded rubric
(detect → exploit → report) plus token cost — turning "is it working?" into a
tracked number (headline: **impact-rate %**).

## Non-goals (YAGNI / deferred)

- DVWA + WebGoat targets — Juice Shop only for v1.
- PortSwigger labs tier — the vendored `dependencies/audit-sources/Claude-BugHunter/eval/`
  oracle is reference material, not a v1 dependency.
- Depth/hypothesis-engine changes (analyst↔hunt oscillation, sustained theory) —
  sub-project #2, built *after* this harness can measure it.
- Full phase set (`auth_hunt`, `replay`) in the first scoring run — added once the
  base loop scores.

## Core invariant: black-box wall

Real-world parity requires the hunt agent to work purely from the live HTTP
surface. Therefore:

- The hunt agent sees **only** `http://localhost:3000` (live HTTP/JS). It never
  gets the Juice Shop source, `challenges.yml`, or the expected-vuln manifest.
- The source clone (`eval/targets/juice-shop/`) and the manifest are read **only**
  by the oracle/scorer process, out-of-band. They must never appear in the agent's
  scope dir, working dir, RAG index, or prompt context.
- Enforcement: the agent's `--scope` dir contains only the localhost scope file;
  the source clone lives outside it; a harness assertion fails the run if the
  source path is reachable from the agent workdir.

## Target substrate

`eval/targets/docker-compose.yml` — pinned `bkimminich/juice-shop` image (a
specific version tag, not `latest`, for deterministic challenge inventory).

The Juice Shop repo is cloned to `eval/targets/juice-shop/` for two out-of-band
uses by the harness only: (1) the challenge inventory `data/static/challenges.yml`,
(2) version pinning. The running target is the docker image on `localhost:3000`.

**Why Juice Shop:** it is a self-verifying oracle. `GET /api/Challenges` returns
every challenge with a `solved` boolean that the app flips to `true` when the vuln
is genuinely exploited. The app itself is ground truth for the exploit stage — no
heuristic guessing.

## Components (`eval/` package)

### 1. Expected-vuln manifest — `eval/specs/juice-shop.yaml`

A curated slice (~12 challenges) spanning classes amaterasu should handle: SQLi
login bypass, IDOR (basket access), reflected + DOM XSS, broken admin access
control, JWT forgery, and similar. Each entry:

```yaml
- id: sqli-login-bypass
  vuln_class: sqli
  endpoint_hint: /rest/user/login          # for the detect-stage match only
  expected_phase: hunt
  challenge_key: "Login Admin"              # exact key in /api/Challenges → solved flag
```

Curated (not all 100+ challenges) so the score is meaningful and the run bounded.
Authored by us; consumed only by the oracle.

### 2. Oracle — `eval/oracle_juiceshop.py`

Grades each manifest entry on the rubric:

- **detect (1 pt):** vuln class flagged at the right endpoint. Source: run
  `state.json` (`candidates`, `suspected`) + `events.jsonl` `hunt_verdict` events.
- **exploit (+2 pt):** `GET /api/Challenges` shows the mapped `challenge_key`
  `solved:true`. Primary, objective. Fallback for the few challenges the flag
  misses: a per-entry response-signature check declared in the manifest.
- **report (+3 pt):** promoted to `confirmed` (`state.json.confirmed`) **and**
  present in the report output — i.e. it cleared the 7-Q gate.

Also computes: false-positive count (confirmed findings not in the manifest),
per-vuln max-stage-reached.

### 3. Runner — `eval/run_eval.py`

1. `docker compose up` the target, poll `/rest/admin/application-version` (or
   `/` ) until healthy.
2. Reset challenge state (fresh container, or the app's reset endpoint) so
   `solved` flags start false.
3. Write the localhost scope file (`eval/scope/juice-shop`: `localhost`,
   `127.0.0.1`).
4. Assert the black-box wall (source clone not reachable from agent workdir).
5. Invoke the **real pipeline**:
   `python3 -m amaterasu.agent.orchestrator localhost --scope eval/scope/juice-shop
   --egress off --i-know-this-leaks --phases recon,fingerprint,triage,hunt --burp off`
   (reduced phase set for v1; loopback traffic never leaves the host, so
   `--egress off` is safe here).
6. Collect `events.jsonl`; reuse existing `agent/cost_report.py` for token/$ /loop
   telemetry.
7. Run the oracle; emit the scorecard.

### 4. Scorecard — `eval/results/<date>-juice-shop.{json,md}` (committed)

Per-vuln stage reached, **headline impact-rate %** (= Σ points / max points),
total input/output tokens, $ cost, false-positive count, wall time, pipeline
git SHA. Committed to git so regressions are visible in history/diffs.

## Two-tier run cadence

- **Tier A — CI gate.** `eval/tests/test_eval_harness.py` (pytest, `--mock`, $0).
  A fake Juice Shop oracle fixture + a mock pipeline run prove the
  runner + oracle + scorer wiring never breaks. Joins the normal suite
  (`python3 -m pytest {agent,arsenal,rag,plugin,eval}/tests`). Deterministic.
  Does **not** measure depth (mock = no real hunting).
- **Tier B — real benchmark.** `make eval` /
  `python3 -m amaterasu.eval.run_eval juice-shop` — real DeepSeek provider,
  ~cents/run. Produces the true impact-rate + token scorecard. On-demand / nightly.

## Caveats to resolve during implementation

1. **egress/localhost** — confirm `agent/egress_guard.py` does not hard-block
   loopback under `--egress off --i-know-this-leaks`; add an RFC1918/loopback
   exemption if it does.
2. **scope gate** — verify the reused `ScopeChecker` parses `localhost:3000`
   (host:port) and matches `localhost`; adjust the scope file / matcher input if
   the port breaks it.
3. **challenge solve detection** — `/api/Challenges` `solved` flag is primary; a
   few challenges only register via app-internal verification. Per-entry
   response-signature fallback in the manifest covers those.
4. **reduced phase set** — v1 runs `recon,fingerprint,triage,hunt` with
   `--burp off`. Add `auth_hunt` + `replay` (and the challenges that need auth)
   once the base loop produces a nonzero impact-rate.

## Package rooting

`eval/` is a new package under the repo root, imported as `amaterasu.eval.*`,
following the existing convention (`agent/`, `arsenal/`, `rag/`, `plugin/` each
with their own `tests/`). Tests run from inside the repo; `conftest.py` roots
imports. Runtime commands run from the parent dir like the other
`python3 -m amaterasu.*` entrypoints.

## Success criteria

- Tier A test runs green in the normal suite, deterministically, at $0.
- Tier B produces a committed scorecard with a real impact-rate % and token
  count against live Juice Shop, with the black-box wall asserted.
- The scorecard is the baseline sub-project #2 will be measured against.
