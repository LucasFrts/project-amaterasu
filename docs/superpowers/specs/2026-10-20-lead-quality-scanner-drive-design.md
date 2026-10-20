# Lead-quality: default param-discovery + deterministic scanner drive — design

**Date:** 2026-10-20
**Branch:** `feat/lead-quality-scanner-drive`
**Author:** amaterasu session (Opus) + prior telemetry audits
**Status:** APPROVED (builder-check returned, resolutions folded in — see Review resolutions)

## Intent / why

Impact rate vs Juice Shop sits flat (~19%) because the **leads are hollow, not the
recon**. The 2026-10-19 miss rollup: `91 hunted-empty, 0 not-seen,
0 seen-not-dispatched, 0 candidate-rejected`. The telemetry audit of that run
(`a9f00a5`, `targets/localhost/localhost/events.jsonl`) found two concrete,
*generic* mechanisms behind the hollow leads:

1. **The injection surface never carries a param.** `endpoint_matrix._raw_classes`
   (endpoint_matrix.py:153) emits a param-carrying xss/sqli lead ONLY
   `for p in ep["params"]`. A path mined with no `?param=` (most js-catalog /
   crawl endpoints) therefore yields only `param=""` root leads. The hunter tests
   the root, sees no reflection, and kills the lead. "A stronger param lead was
   never served." The one tool that fixes this — `arjun` (hidden-param discovery)
   — IS wired (`recon_dispatch.dispatch_param_discovery_stages`, in arsenal
   `EXPOSED`) but is dispatched **only against `theory.stages` from the
   recon-strategist** (orchestrator.py:1627), which is opt-in
   (`--recon-strategist`, default OFF). So on a default run, param discovery never
   runs at all.

2. **The confirming scanners are never driven.** On the `a9f00a5` run:
   `dalfox=0, xsstrike=0, arjun=0, x8=0, ffuf=0` tool-calls out of 772; the hunt
   spent 447 on `shell` (curl) + 197 on replay. XSS = 4 verdicts, ALL
   `surface_reached=False`, killed. dalfox/xsstrike are in `VULN_CLASS_TOOLS["xss"]`
   AND arsenal `EXPOSED` (reachable) — but the tool-guidance-playbooks fix
   (2026-07-16) only *suggests* them in the hunt prompt. **Suggestion is proven
   insufficient: the LLM reads the playbook and still curls.** Nothing
   deterministically drives the confirming scanner when a reflective lead reaches
   surface.

These are two independent root causes of the same symptom. Fixing them is the
highest-leverage, lowest-recon-cost move left, and both are generic (not a
Juice-Shop-specific priority flip — see `feedback_generic_over_juiceshop`).

## Goals

- **G1 (Fix B — param discovery by default):** run `arjun` hidden-param discovery
  against live, in-scope hosts in the **default** recon path (not gated behind the
  opt-in recon-strategist), so discovered params feed `endpoint_matrix` and real
  `?param=` injection leads get served.
- **G2 (Fix A — deterministic scanner drive):** when a hunt lead in a
  scanner-backed injection class **reaches surface** but the LLM returns **no
  candidate**, deterministically drive the matching read-only confirming scanner
  (XSS → `dalfox`/`xsstrike`, with the existing chrome DOM path for dom-xss). If
  the scanner yields a reflected-context / PoC, synthesize a **scope-audited,
  never-auto-confirmed** candidate that flows into the normal validate 7-Q gate.
- **G3:** both changes measurable in telemetry (new events) and covered by tests
  that run under `--mock` with no network.

## Non-goals

- Not changing `HUNT_WAVE_WIDTH` or the breadth quota (that is the *separate*
  width/depth A/B tracked in `project_flat_impact_root_cause_2026_10_19` — do it
  after this, with its own same-sha runs).
- Not fixing the `turns_used` emitter or `vuln_class` normalization (separate
  measurement-blocker tasks; noted but out of scope here).
- Not adding any new LLM phase. Both fixes are deterministic code (CLAUDE.md:
  "deterministic wherever possible").
- Not touching the safety tiers: no tool leaves the `EXPOSED` allowlist, no
  aggressive/write/flood tool is auto-driven.

## Anti-goals (what makes this a failure even if it "works")

- **A scanner firing against an out-of-scope host.** Every scanner drive MUST pass
  the same `scope_gate` + egress tier as every other tool call, pre-dispatch AND
  post-PoC. A finding whose scanner traffic touched an out-of-scope host is not
  promoted.
- **Auto-confirming a finding from a scanner.** The 7-Q gate still owns promote.
  The scanner drive produces a *candidate with evidence*, exactly like
  `impact_validation` produces replay evidence — it never sets `confirmed=true`.
- **Unbounded tool spend / DoS.** A per-run budget caps scanner drives; a single
  lead drives at most one scanner once; `sqlmap` and any `aggressive:true` tool are
  NOT in the default drive set (sqli stays LLM-driven / human `--confirm`).
- **A Juice-Shop-specific hack.** No target name, no challenge list, no hardcoded
  path in the logic.

## Constraints

- Package rooting per CLAUDE.md (`amaterasu.<sub>`; tests from inside repo).
- All external deps injectable (`runner_fn`, `scope_gate`, provider) so `--mock`
  and tests stay honest.
- Reuse existing machinery: `recon_dispatch.dispatch_param_discovery_stages`,
  `arsenal` runner via `runner_fn`, `endpoint_matrix`, the `impact_validation`
  evidence→gate pattern, `elog`/subsystem telemetry, `tool_playbook.VULN_CLASS_TOOLS`.
- Must not regress the existing full test suite (`agent/arsenal/rag/plugin` tests).

## Design

### Fix B — default param discovery (G1)

> **REVISED after builder-check (see Review resolutions §R1/§R2).** The first draft
> said "just lift the existing dispatch out of the recon-strategist block, zero
> matrix changes." That is WRONG: `dispatch_param_discovery_stages`
> (recon_dispatch.py:363) emits surface hard-coded as
> `{"vuln_class":"generic","param":p,"url":host_root}`, and the hunt lead-build
> (orchestrator.py:1918) spreads seeded surface **verbatim** — it never re-runs the
> matrix. So a literal lift ships weak *generic root* leads, exactly what we are
> killing. And arjun would hit only the host **root**, while the hollow leads are
> specific mined endpoints (`/api/foo`) that carry no `?param=`. Fix B must run
> arjun against the **param-less mined endpoints** and feed each discovered param
> back through the matrix.

**Mechanism.** A new deterministic surface-builder that runs during the recon/triage
path regardless of `--recon-strategist`, mirroring `_fingerprint_endpoint_surface`
(orchestrator.py:3415 — the existing pattern that turns a parameterized URL into
xss/sqli leads):

1. **Select targets.** From the host's current surface (crawl + js-catalog mined
   endpoints), pick the endpoints that have **no params yet** (`not ep["params"]`),
   ranked sensitive/high-value first, plus the host root as a cheap baseline. Cap at
   `PARAM_DISCOVERY_ENDPOINT_CAP` (config, default e.g. 20) endpoints per host and
   `PARAM_DISCOVERY_HOST_CAP` (default 25) hosts per run — an **endpoint** budget,
   not just a host budget (§R2).
2. **Discover.** Run `arjun` against each selected endpoint URL via the scope-gated
   `runner_fn` (not only the host root), gated by `policy_gate.allows_tool("arjun",
   "recon")`. Dedupe endpoints already param-discovered this run (via `sd` state).
3. **Re-matrix.** For each `(endpoint, discovered_param)`, build the parameterized
   URL (`endpoint_path?param=FUZZ`), call `url_to_endpoint` → `endpoint_vuln_classes`
   (endpoint_matrix.py) to produce the real `(xss, param, …)` / `(sqli, param, …)`
   leads, and merge THOSE into surface via `sd.add_surface` — not the raw generic
   entry. This is the step the first draft wrongly called unnecessary.
4. **Telemetry.** Emit `recon_dispatch` `{new_param_surface_count, endpoints_probed,
   params_found}`.

- **Decision (builder's call, documented):** default-ON. arjun is in `EXPOSED`,
  scope-gated, read-only enumeration, now endpoint-bounded. Escape hatch
  `--param-discovery off` (mirrors `--no-recon-strategist`).
- **Dependency note (§R2):** Fix A's `should_drive` requires a concrete param on the
  lead. Fix B is therefore the **prerequisite that makes Fix A able to fire** — they
  are a chain, implemented and tested in order B → A, not two independent fixes.

### Fix A — deterministic scanner drive (G2)

**New module `agent/scanner_drive.py`** (sibling of `impact_validation.py`,
same shape: pure, deterministic, injectable deps):

```
SCANNER_CONFIRM_CLASSES = {"xss": ["dalfox", "xsstrike"], "dom-xss": ["dalfox"]}
# sqli/nosqli DELIBERATELY excluded from the default drive — sqlmap is
# aggressive:true; sqli stays LLM-driven or human --confirm. (Extending the set is
# a later, separately-gated change.)

def should_drive(lead, verdict) -> bool:
    # fires iff: class in SCANNER_CONFIRM_CLASSES, verdict.surface_reached is True,
    # verdict has no confirmed candidate, lead has a concrete param (or a dom-xss
    # route), and the run's scanner-drive budget is not exhausted.

def drive(lead, *, scope_gate, runner_fn, budget) -> dict | None:
    # scope-check the exact target URL first (fail-closed). Run the first available
    # confirming tool via runner_fn (read-only, EXPOSED). Parse its output for a
    # reflected-context / PoC marker. Return a compact evidence dict
    # {tool, param, reflected_context, poc, raw_excerpt} or None. Never confirms.
```

**Hook point.** In the hunt-lead close path in orchestrator, at the point where a
lead with `surface_reached=True` would be classified `hunted-empty` with no
candidate: call `scanner_drive.should_drive` → `drive`. On evidence, synthesize a
candidate dict (same shape the hunt would emit: `{vuln_class, url, param,
evidence, confirmed: false, source: "scanner_drive"}`) and route it through the
existing `_validate_candidate` 7-Q gate. Emit a `scanner_drive` subsystem event
(`{fired, tool, param, got_evidence}`) so health/telemetry can grade it (DEAD if a
reachable xss lead existed but it never fired).

**Budget (thread-safe — §R3).** The hook fires inside the concurrent hunt wave
(`HUNT_WAVE_WIDTH`, default 4), so the budget counter and the per-lead "drove
already" set are shared mutable state across threads. The orchestrator owns a
`threading.Lock`-guarded reservation: `scanner_drive.drive` receives an injected
`try_reserve() -> bool` callable that atomically checks+decrements the budget and
records the lead key; the pure module never touches a global. `SCANNER_DRIVE_BUDGET
= max(2, live_hosts)` drives/run (config), reserved per actual tool run. One drive
per lead (enforced by the reservation's lead-key set). Concurrent dalfox runs are
allowed — scanner_drive goes through `runner_fn`/`run_tool` (separate subprocess),
NOT the shared arsenal MCP session, so it sidesteps the MCP-session-contention bug;
only the counter needs the lock.

**Why a post-hunt deterministic drive, not a stronger prompt.** The 2026-07-16
playbook-suggestion approach was measured ineffective (dalfox 0/772). Determinism
is the project's stated default for anything that doesn't need LLM judgment;
"confirm reflection with the XSS scanner" needs none.

## What's left to the builder

- Exact orchestrator hook line for Fix A (the lead-close/`_lead_outcome` site) and
  Fix B (the deterministic recon stage, alongside screenshots/service-scan).
- Output parsing for `dalfox`/`xsstrike` (reflected-context / PoC markers) — mine
  the real tool output shape from `arsenal/tools.yaml` + the existing playbooks;
  keep the parser a pure function with table-driven tests.
- Config constants (`PARAM_DISCOVERY_HOST_CAP`, `SCANNER_DRIVE_BUDGET`,
  `SCANNER_CONFIRM_CLASSES`) and the two CLI escape flags.
- TDD: write the failing tests first (see Test plan).

## Test plan (all offline, `--mock`-safe)

- `scanner_drive` unit tests: `should_drive` truth table (class in/out of set,
  surface_reached T/F, candidate present/absent, param present/absent, budget 0);
  `drive` with a fake `runner_fn` returning canned dalfox output → evidence dict;
  `drive` with an out-of-scope URL → None + no runner call (fail-closed);
  output-parser table tests (reflected vs clean vs error).
- Fix B unit tests: `param_discovery_stages_for_hosts` builds one stage/host,
  dedupes, respects host cap; dispatch merges params into surface; policy-deny path
  emits telemetry and runs nothing.
- Orchestrator wiring test (mock provider + fake runner): a hunt lead that reaches
  surface with no candidate on an xss class drives the fake scanner and the
  synthesized candidate reaches `_validate_candidate`; the scope-gate blocks an
  out-of-scope drive.
- Full suite stays green: `python3 -m pytest {agent,arsenal,rag,plugin}/tests`.
- Health grader: `scanner_drive` subsystem graded FIRED/DEAD/SKIPPED correctly.

## Safety (restates the three deterministic layers)

1. Pre-dispatch scope gate on the exact scanner target URL (fail-closed).
2. ROE: only read-only `EXPOSED` tools auto-driven; no aggressive/write/flood tool.
3. Post-PoC scope audit unchanged — a scanner PoC that touched an out-of-scope host
   is not promoted. 7-Q gate still owns promote; scanner output is EVIDENCE only.

## Review resolutions (builder-check 2026-10-20)

A fresh builder reviewed the first draft against the code and raised three issues
where a wrong guess would reshape the plan. My analysis + decisions:

- **§R1 (dominant) — Fix B as first drafted ships weak generic leads, not `?param=`
  injection leads. CONFIRMED, spec fixed.** The builder is right: the existing
  dispatch emits `vuln_class="generic"` on the host root and the lead-build spreads
  surface verbatim (no re-matrix). Decision: Fix B MUST include the re-matrix step
  (`url_to_endpoint` → `endpoint_vuln_classes` per discovered param), mirroring
  `_fingerprint_endpoint_surface`. This is a new surface-builder, not a 10-line
  move. Fix B section rewritten accordingly.
- **§R2 — run arjun per param-less ENDPOINT, not per host root; Fix A depends on
  Fix B. CONFIRMED, spec fixed.** Decision: target the param-less mined endpoints
  (ranked sensitive-first) + host root as baseline; budget is an **endpoint** cap
  (`PARAM_DISCOVERY_ENDPOINT_CAP`) in addition to the host cap. The two fixes are a
  chain B → A (Fix A's `should_drive` needs the concrete param Fix B now serves);
  implement + test in that order.
- **§R3 — scanner_drive fires in the concurrent wave; budget needs a lock.
  CONFIRMED, spec fixed.** Decision: orchestrator owns a `threading.Lock`-guarded
  `try_reserve()` injected into the pure `scanner_drive.drive`; concurrent dalfox
  runs are fine (subprocess via `runner_fn`, not the MCP session). Budget section
  updated.

Everything else the builder checked (hook reachability of `runner_fn` /
`_validate_candidate`, dalfox/xsstrike `aggressive:False` + `requires_confirmation:
false` so `runner_fn` runs them with no confirm gate) validated against the code —
no change needed.

## Rollout

- Land behind sensible defaults (both default-ON, each with an off-switch), full
  tests green, two code reviews passed → merge to `main`.
- Live impact A/B (does XSS impact rise, does dalfox now fire >0) is **paid + gated
  on a free eval slot** (another session is mid-eval) — run ≥2 same-sha runs/arm
  AFTER merge; record in the flat-impact memory note. Code merges on green tests +
  review, not on the live A/B.
