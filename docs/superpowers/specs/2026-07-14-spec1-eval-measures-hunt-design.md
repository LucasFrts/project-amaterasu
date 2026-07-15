# Spec 1 (detailed) — Eval Measures the Hunt

**Date:** 2026-07-14
**Status:** Approved for planning
**Parent design:** `2026-07-14-vuln-class-breadth-design.md`
**Depends on:** none (Spec 2+3 already landed on `feat/vuln-class-breadth`; this makes their
coverage gain *visible* on the scorecard).
**Out of scope:** the matching rules (Spec 2), the breadth quota (Spec 3), parallel hunts
(Spec 4), skill enrichment (Spec 5). This spec only makes the eval RUN and SCORE the phases
that promote/confirm findings.

---

## 1. Goal

Make the Juice Shop benchmark measure the *pipeline's own confirmed findings*, not just Juice
Shop's `solved` side-effects. Today the eval runs `--phases recon,fingerprint,triage,hunt` —
no `validate`, no `report`, no `auth_hunt` — so:

- `state["confirmed"]` is always `[]` (only `validate`'s 7-Q gate promotes candidate→confirmed).
- `report_text` is always `""` (no `report` phase writes `report*.md`).
- The oracle's top rung `reached_report = exp AND rep` is therefore **structurally
  unreachable**: every challenge caps at detect(1) + exploit(2) = 3 of a possible 6 points.
- Auth-gated challenges (basket/feedback/order IDOR) are never reached (no `auth_hunt`).

After this spec the eval exercises `recon,fingerprint,triage,hunt,auth_hunt,validate,report`,
so a genuinely pipeline-confirmed finding scores the report rung, the `false_positives` metric
becomes real (not trivially 0), and authenticated surface is hunted.

## 2. Current state (what we change)

- `eval/run_eval.py:115` `_default_pipeline_fn` hardcodes
  `"--phases", "recon,fingerprint,triage,hunt", "--burp", "off"`.
- `eval/oracle_juiceshop.py` `score_run` is **already correct** — `exploit` stays oracle-gated
  by Juice Shop's `/api/Challenges` `solved` flag (never the pipeline's self-report), and
  `report` requires `exp AND (confirmed-match OR report_text-hint)`. It just never receives a
  non-empty `confirmed`/`report_text`. **No oracle/scorecard change is needed.**
- `agent/session.py` persists an AuthContext at `<apex_dir>/sessions/<name>.json`
  (`save(apex_dir, ctx)`), shape `{name, origin_apex, probe_url?, cookies{}, headers{}}`.
- `agent/orchestrator.py` `auth_hunt` phase is precondition-gated: it lists
  `session.list_sessions(apex_dir)`, probes each for liveness, and is a **logged no-op** when
  no live AuthContext exists. So enabling the phase is necessary but not sufficient — the eval
  must pre-seed live contexts.
- `eval/blackbox.py` `assert_blackbox` only forbids the Juice Shop *source clone* inside
  agent-visible paths. Seeding an AuthContext (obtained by registering a user over live HTTP,
  exactly what a real attacker could do) does **not** violate black-box.

## 3. Design

Three additive parts. The measurement core (2a) is independent and lands first; auth (2b/2c)
is layered on top.

### 3a — Phase-set (the measurement core)

Change the default pipeline phase string to
`recon,fingerprint,triage,hunt,auth_hunt,validate,report` and add `--auth-transport raw`
(headless HTTP replay; the eval has no browser). A **guard test** asserts the default pipeline
command contains `validate`, `report`, and `auth_hunt` so the phase set can't silently regress.
The Tier-A ($0 mock) wiring test injects its own `run_pipeline_fn`, so it is unaffected.

### 3b — Juice Shop auth provisioning (deterministic, over live HTTP)

A new helper `eval/juiceshop_auth.py`:
- `register_and_login(base, email, password, *, http_post) -> str` — POST `/api/Users`
  (register) then POST `/rest/user/login`; returns the JWT from
  `authentication.token`. `http_post` is injected (real `urllib` in prod, fake in tests).
- `build_context(name, base, token) -> dict` — returns the AuthContext dict:
  ```python
  {"name": name, "origin_apex": "localhost",
   "probe_url": f"{base}/rest/user/whoami",
   "cookies": {"token": token},
   "headers": {"Authorization": f"Bearer {token}"}}
  ```
  (`/rest/user/whoami` returns the user JSON with a valid Bearer and no login-marker → the
  session doctor reads it as live; `origin_apex="localhost"` makes `auth_applies` match the
  `localhost` target.)
- `seed_contexts(apex_dir, base, users, *, http_post, save_fn) -> list[str]` — provision each
  user and `session.save` its context; returns the seeded names.

Two users are provisioned (`eval-user-a`, `eval-user-b`) so `auth_hunt`'s cross-account authz
replay has an own-vs-cross pair.

### 3c — Wire seeding into the eval run

In `_default_pipeline_fn._run()`, after `_reset_agent_workdir(workdir)` (which wipes the
workdir each run) and **before** the orchestrator subprocess, call
`seed_contexts(workdir / "localhost", "http://localhost:3000", [...])`. The contexts land at
`workdir/localhost/sessions/*.json`, exactly where the orchestrator's `auth_hunt` reads them.

## 4. Units & interfaces

| unit | file | responsibility | deps |
|---|---|---|---|
| phase-set + transport | `eval/run_eval.py` `_default_pipeline_fn` | run validate/report/auth_hunt | none |
| auth provisioning | `eval/juiceshop_auth.py` (new) | register→login→JWT→AuthContext, seed | `agent.session.save` (injected) |
| seed wiring | `eval/run_eval.py` `_default_pipeline_fn._run` | seed contexts post-reset, pre-subprocess | above |
| guard test | `eval/tests/test_run_eval_wiring.py` | assert phases + seeding present | — |
| provisioning test | `eval/tests/test_juiceshop_auth.py` (new) | fake-HTTP unit test of the helper | — |

## 5. Testing

- **Guard (Tier A, $0):** assert `_default_pipeline_fn`'s command list contains `validate`,
  `report`, `auth_hunt`, and `--auth-transport raw`; assert `_run` seeds ≥2 contexts (via an
  injected fake seeder / fake HTTP) into `workdir/localhost/sessions/` before spawning the
  subprocess.
- **Provisioning unit:** `register_and_login` with a fake `http_post` returning a canned
  register + login body yields the token; `build_context` yields the exact AuthContext shape;
  `seed_contexts` writes N session json files with valid `cookies`/`headers`/`origin_apex`.
- **Oracle regression:** existing `test_oracle_juiceshop.py` stays green (no oracle change).
- **No-regression:** full `eval/tests` green; `agent/tests` untouched.

## 6. Risks & mitigations

- **auth_hunt still no-ops in a real run** if the liveness probe (which routes through the
  egress send_fn) can't reach `localhost:3000` under `--egress off`. This is a **live-only
  unknown** — the Tier-A mock can't exercise it. Mitigation: the phase emits a
  `auth_hunt_skipped` vs `auth_hunt_done` event; the scorecard/plan's final step is a real
  Tier-B run (user-gated, paid) whose event log confirms `auth_hunt_done` with
  `live_contexts >= 1`. If it skips, the fix is a follow-up (route the doctor probe direct
  under `--egress off`), not a silent pass.
- **Cost creep:** validate (7-Q per candidate) + report + auth_hunt add LLM spend per eval run.
  Accepted — measuring the real pipeline is the point; bounded by `compute_auth_hunt_budget`.
- **False positives now visible:** `validate` populating `confirmed` makes `score_run`'s
  `false_positives` count real. This is desired honesty, not a regression; the 7-Q gate owns
  keeping it at 0.
- **Juice Shop registration schema drift:** if `/api/Users` requires more fields, provisioning
  fails loudly (raises) rather than silently seeding a dead context — the guard is the seeded
  count.

## 7. Explicit non-goals

- No oracle or scorecard scoring change (already correct).
- No change to the hunt/validate/report phase logic itself.
- No new vuln classes, quota, or parallelism (Specs 2/3/4).
- Fixing a real-run auth_hunt liveness skip (if observed) is a scoped follow-up, not this spec.
