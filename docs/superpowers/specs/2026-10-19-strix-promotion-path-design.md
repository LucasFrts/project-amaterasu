# Strix Promotion Path — Design

**Date:** 2026-10-19
**Status:** approved to build (user directed: create spec → self-review → plan → implement)

## Intent / Why

Strix is integrated (`strix_exploit` phase) but produces **zero** impact, by two
independent blockers diagnosed 2026-10-19. This spec fixes the one that blocks value
everywhere — the **structural dead-end** — and explicitly defers the other.

Today `agent/strix_integration.ingest_strix_run` maps every strix finding to
`sd.add_hypothesis(cand, gate_result)`. Per `blackboard.py`'s own `add_hypothesis`
docstring, a hypothesis is "recorded for observability … never validated or reported
by anything downstream." So even a genuine strix RCE lands in a bucket nothing reads →
0 confirmed findings, 0 eval impact, no matter how good the run.

This was a **deliberate** conservative choice (strix_integration.py:1-21): strix reports
"fully-verified / 100% sure" findings as structured title/description/impact/poc text,
with no raw HTTP request/response pair — exactly the agent self-assessment amaterasu's
7-Question Gate exists to *not* trust. A native candidate only reaches
`sd.add_candidate()` after `evidence.gate()` classifies it off a real request/response.
The module docstring itself names the correct fix (lines 17-19): *"feeding its endpoint
back into the hunt worklist for a native, request/response-backed re-probe."* This spec
builds exactly that.

## Goals

1. **Seed strix findings as surface leads.** A new `strix_integration` function maps each
   in-scope strix finding to a standard surface-lead dict (the same shape every surface
   producer emits, deduped by `(url, param, vuln_class)`), with its freeform
   `vuln_class` (strix emits `cwe`/`title`) run through `vuln_catalog.coerce_vuln_class`
   so it routes to the right specialist skill + toolchain. `case:"strix"`,
   `source:"strix"`, and the strix finding id + poc note carried as evidence.
2. **Bounded native re-hunt → real evidence → candidate.** The `strix_exploit` phase,
   after ingest, runs a **bounded** native re-hunt over those seeded leads, reusing the
   *existing per-lead hunt dispatch* (never a duplicated hunt agent). A lead that the
   native hunt confirms off a real request/response reaches `add_candidate()` via the
   normal `evidence.gate()` path — so the subsequent `validate` and `report` phases pick
   it up like any other candidate. Promotion happens **only** through native evidence,
   never from strix's self-report.
3. **Keep the hypothesis record.** `add_hypothesis` ingest stays (observability +
   scope-audit unchanged). The re-hunt is **additive**: a strix finding the native
   re-hunt cannot confirm remains exactly what it is today — a recorded hypothesis.
   Every failure path degrades to current behavior.
4. **Re-hunt NEW surface only.** A strix lead whose `(url, param, vuln_class)` was
   already hunted by the native wave this run is skipped — the native hunt already
   covered it, and strix's value is the surface the black-box hunt could not reach. This
   is also what keeps the cap spent on genuinely new leads.
5. **Bounded + observable.** A config cap (`STRIX_REHUNT_CAP`) limits how many strix
   leads are re-hunted per run (ranked by strix severity). A `strix_promoted` telemetry
   event records {leads_seeded, rehunted, candidates}.

## Non-goals (explicitly deferred — do NOT build here)

- **Bridge loopback de-proxy** (eval reachability). Strix still can't reach a loopback
  juice-shop target; that is Blocker B and a separate strix-enablement item. This spec
  is testable without it (unit tests inject strix findings + a fake re-hunt seam).
- **Egress iptables seal / un-gating real targets.** `_strix_egress_or_skip` still skips
  real targets; this spec does not touch that gate. Promotion applies to whatever strix
  findings exist (today: loopback/eval runs; later, real targets once the seal lands).
- **Changing strix's own invocation**, timeout, or output format.
- **A new LLM phase.** The re-hunt reuses the existing hunt dispatch; no new auto-LLM
  phase token.

## Anti-goals (would make this a failure even if it "works")

- A strix finding reaching `confirmed`/reported **without** a native request/response
  that `evidence.gate()` classified. The whole safety premise is that strix's own claim
  is never trusted; promotion must ride the same gate every native candidate does.
- The re-hunt touching an **out-of-scope** host. Scope audit on ingest stays, and the
  seeded leads flow through the same pre-dispatch scope gate + post-PoC audit as every
  lead.
- Unbounded cost: strix can emit many findings; re-hunting all of them would blow the
  hunt budget. The cap is mandatory.
- Any regression to the main hunt or to `--mock` (the re-hunt seam must be injectable so
  mock/tests never spawn a real hunt).

## Constraints

- Deterministic-code-first: the mapping (finding → surface lead) and the cap/ranking are
  pure code. The only judgment is the native hunt itself, which already exists.
- All deps injectable: the re-hunt is invoked through a seam the orchestrator already has
  in scope (provider/runner/intel); tests and `--mock` pass a fake that returns a
  scripted result, so no network/LLM is touched.
- `coerce_vuln_class` (shipped `ebf8698`) is the canonicaliser for strix's freeform class.
- Scope gate + post-PoC audit unchanged; `scope_audit` on ingest unchanged.

## The how (decided)

- **`strix_integration.to_surface_lead(finding) -> dict`** — mirror `to_hypothesis`'s
  field extraction but emit a surface-lead dict: `{url, host, param, vuln_class(coerced),
  method, impact_tier, case:"strix", source:"strix", seed:{…strix evidence…},
  strix_finding_id}`. `url`/`param`/`vuln_class` are the load-bearing dedup triple.
- **`strix_integration.ingest_strix_run`** gains, alongside the hypothesis writes, the
  collection of in-scope findings' surface leads; returned to the caller (extend the
  `counts` return into a small result carrying both counts and the leads list, or a
  sibling function — builder's call). Out-of-scope findings are excluded exactly as today.
- **Orchestrator `strix_exploit` block** (after ingest): seed the leads via
  `_sd.add_surface(leads)`, then re-hunt up to `STRIX_REHUNT_CAP` of them (ranked by
  strix severity) through the existing per-lead hunt dispatch, via an injectable
  `strix_rehunt_fn` seam (defaults to the real dispatch; `None`/mock skips). Emit
  `strix_promoted`. Candidates produced land on `_sd` and flow to `validate`/`report`.
- **`config.STRIX_REHUNT_CAP`** — small default (e.g. 3); one source of truth.

## Verification the builder must confirm (not assumed)

- **`validate` consumes candidates added during `strix_exploit`.** The phase machine runs
  `validate` after `strix_exploit`; confirm it reads candidates fresh off the blackboard
  so a candidate the re-hunt promotes is actually validated+reported. If validate's
  candidate set was snapshotted earlier, the re-hunt must add through the same path that
  set reads. A test must assert end-to-end: strix finding → (fake confirming re-hunt) →
  candidate on `_sd` that validate would see.
- **Dispatch-reuse size.** Identify the existing per-lead hunt dispatch the main wave uses
  (around the `prepared`/`run_wave` path). If a single reusable callable exists, thread it
  as the default `strix_rehunt_fn`. If it is only an inline closure, extract a minimal
  `hunt_one_lead(item, …)` the main wave and the strix re-hunt both call — a mechanical
  extraction, not a rewrite. A full hunt-agent duplication is out of scope; if even the
  minimal extraction proves large, STOP and flag it rather than copy-pasting the dispatch.

## What's left to the builder

- Thread the identified/extracted per-lead dispatch as the default `strix_rehunt_fn`
  (injectable; `--mock`/tests pass a fake). Do not duplicate the hunt agent.
- Whether `ingest_strix_run` returns an extended result object or a sibling
  `strix_surface_leads(run_dir, scope_gate)` is added — pick the smaller diff that keeps
  the hypothesis path unchanged.
- Exact `strix_promoted` event field names (consistent with sibling `subsystem(...)`/
  `emit(...)` calls).
- Ranking tie-break within the cap (severity rank exists: `_SEVERITY_RANK`).
