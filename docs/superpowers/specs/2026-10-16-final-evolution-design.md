# Final Evolution Design — SP-B + SP-D + SP-C — design

Date: 2026-10-16
Status: approved-for-planning
Sub-project: closes the "assertiveness & firepower" program (A → B → D → C) started by SP-A
(`docs/superpowers/specs/2026-10-03-arsenal-health-gate-design.md`, merged).

## 1. Why

SP-A shipped the discovery layer's health gate: the arsenal's tools now prove
they work before a run starts, instead of silently emitting nothing. That
closes the bottleneck SP-A's own §1 measured (0 confirmed findings from 130
leads, 65% `surface_reached=False`) at the *discovery* layer. It does not
touch what happens once discovery is healthy: how deep the surface goes
(SP-B), how precisely the hunter spends its budget on what discovery hands
it (SP-D), or whether a dedicated exploit-automation agent gets commanded
against triaged candidates (SP-C).

This spec was scoped by a 4-way parallel audit of the current codebase
(2026-10-16) rather than fresh brainstorming, because three of the four
items turned out to already be partially done or fully researched:

- **SP-B** (surface depth): 2 of 4 original items (`js_api_miner` always-on,
  sourcemap mining) were *already shipped* before SP-A was even written —
  the SP-A spec's "out of scope" framing was stale. Only 2 real gaps remain.
- **SP-D** (hunter precision): all 3 items confirmed **not started**, with
  exact file:line evidence and a smallest-fix already identified for each.
- **SP-C** (Strix): had no spec at all, just a one-line mention. A dedicated
  research pass (not a code audit — Strix is external) produced a concrete
  integration recommendation, reproduced in §4 below.
- **Group C** (msf/nuclei/cve chaining, `2026-08-29-groupC-msf-cve-chaining-design.md`):
  audited and confirmed **fully implemented and merged** — not part of this
  spec, mentioned here only to close the loop on the roadmap.

## 2. Scope

**In scope:**
- SP-B item 2: bundle SCA (JS dependency/library version fingerprinting).
- SP-B item 4: port/version intel → `endpoint_matrix` (tech-conditioned vuln
  classes, not just URL-shape ones).
- SP-D item 1: evidence floor before candidate promotion (the "hollow
  promotion" bug).
- SP-D item 2: vuln-class taxonomy drift visibility (telemetry, not a hard
  enum — see §3.3 for why not).
- SP-D item 3: CVE-analyst / senior-consult budget coordination.
- SP-C: Strix as a commanded, opt-in, confirm-gated exploit-automation phase.

**Out of scope, deliberately:**
- Re-opening the finding_gate's deliberate "unknown label passes through
  unchanged" design (documented reasoning in `finding_gate.py:57-64` against
  a hard taxonomy enum — over-merging distinct findings is the worse error).
  SP-D item 2 here is additive telemetry only.
- Strix's own commercial/cloud offering, auto-fix/PR generation, and
  local-directory (writable) target mode — never invoked by amaterasu.
- A second full health-gate system for Strix's container. It gets a bounded
  wall-clock timeout and a minimal doctor check, not SP-A's full preflight
  probe architecture — that's justified investment for 35 arsenal tools
  used on every run, not for one opt-in phase.

## 3. SP-B — surface depth (2 remaining items)

### 3.1 Bundle SCA (dependency/library versions)

**Current state** (audited): `agent/js_api_miner.py` extracts API endpoint
templates and hosts (`mine_endpoints`, `discover_api_hosts`) but never parses
a bundle for library names/versions. `agent/cve_match.py` matches CVEs only
against `fp["server"]["tech"]/versions` (nmap/wappalyzer-sourced), with zero
cross-reference to JS bundle contents. No SCA code exists anywhere in the
repo (`grep -r "SCA\|retire.js\|known_vulnerable_lib"` → zero hits).

**Decision:** add a bundle-level library/version fingerprinter as a new
function in `agent/js_api_miner.py` (same module already parsing bundle
text, same place sourcemap-recovered sources land), not a new external tool.
Match against a small, versioned table of common JS library
version-signature regexes (jQuery, Angular, Vue, Lodash, Moment, etc. — the
same libraries `retire.js` tracks) rather than shelling out to a new arsenal
tool; this keeps it deterministic code per the repo's design philosophy and
avoids a second container dependency for a narrow feature.

**Wiring:** feed matches into `fp["server"]["versions"]` under a distinct
key (e.g. `js_libs`) alongside the existing nmap/wappalyzer-sourced entries,
so the *existing* `cve_match.py` call sites need no new integration — they
already iterate `fp["server"]["versions"]`.

### 3.2 Port/version intel → `endpoint_matrix`

**Current state** (audited): `agent/endpoint_matrix.py`'s
`endpoint_vuln_classes()` classifies purely on `method`/`path`/`params`/
`sensitive` (verified full file read) — no `host`, `port`, or service/version
field anywhere. nmap/naabu service-version data DOES flow somewhere
(`dispatch_service_scan_stages()` → `fingerprint.merge_service_scan()` →
`fp["server"]["tech"]/versions"` → re-run of `cve_match`/`msf_match`) — a
complete, working pipeline, just not the URL-classification one SP-B named.

**Decision:** extend `endpoint_vuln_classes()` to accept an optional
`host_tech: dict | None` parameter (the host's `fp["server"]["tech"]`/port
list) and add tech-conditioned rules on top of the existing URL-shape rules
— e.g. a bare high port with a known-vulnerable service version bumping
tier/rank, or service-specific classes (SMB/RDP-class bugs) that have no URL
at all. Additive: existing callers that don't pass `host_tech` get today's
behavior unchanged.

## 4. SP-D — hunter precision (3 items, all unstarted)

### 4.1 Evidence floor before promotion ("hollow promotion" fix)

**Current state** (audited, file:line verified):
`agent/orchestrator.py:400-418`, `_lead_outcome()`:

```python
def _lead_outcome(data, made_progress, *, cands_after, cands_before,
                  no_progress, had_reply: bool = True):
    if cands_after > cands_before:
        return ("confirmed", "candidate_promoted")
    ...
```

Line 405-406 is the entire promotion gate — a candidate-count delta, nothing
else. No check on `surface_reached`, `payloads_tried`, or any evidence field
from the hunt reply. Downstream the 7-Q gate / `finding_gate.py` catch the
resulting false positives (correctness is preserved), but validate/consult
budget is wasted on hollow promotions — this is a budget-waste problem, not
a correctness one, exactly as the SP-A §1 numbers showed (85/130 leads
`surface_reached=False`, yet 24 were promoted by the hunter).

**Decision:** add `surface_reached: bool` (the hunt persona already has this
concept internally — it's the SP-A §1 metric name) to the hunt reply
contract, and gate the `"confirmed"` branch in `_lead_outcome()` on it:

```python
if cands_after > cands_before and data.get("surface_reached"):
    return ("confirmed", "candidate_promoted")
```

A candidate-count delta with no surface reached falls through to the
existing `no_progress`/`no_candidate` capped paths — no new path, no new
state machine.

### 4.2 Vuln-class taxonomy drift visibility

**Current state** (audited): `agent/vuln_catalog.py`'s `normalize_vuln_class`
deliberately passes unknown tokens through lower-cased and stripped
(docstring: "unknown tokens pass through... guessing would silently merge
genuinely distinct findings"). `agent/finding_gate.py:57-64`
(`canonical_finding_class`) documents the same deliberate choice. This is an
intentional, already-reasoned design decision, not an oversight — re-opening
it is explicitly out of scope (§2).

**Decision:** add a pure, additive telemetry counter — when
`normalize_vuln_class` (or `canonical_finding_class`) sees a token outside
`CANONICAL_CLASSES`, log one `vuln_class_unrecognized` event to `events.jsonl`
naming the raw token and which module saw it. Zero behavior change to
promotion or dedup; makes drift visible (e.g. in `cost_report.py`'s summary)
without touching the documented design tradeoff.

### 4.3 CVE-analyst / senior-consult budget coordination

**Current state** (audited): `agent/consult.py`'s `ConsultLedger` sizes
itself via `consult_budget(live_hosts)` = `max(1, ceil(live_hosts/5))`
(`agent/config.py:469-471`), independent of anything `cve_analyst.py` spends.
`agent/cve_analyst.py:run_cve_analyst()` has no budget/ledger concept at
all — it runs once per host whenever there are local CVE candidates or a
fingerprinted product, on `MODEL_MID`, uncapped. The two phases
(`cve_analyst` dispatch at `orchestrator.py:1376`, `ConsultLedger`
construction at `orchestrator.py:1435`) never reference each other
(confirmed by grep — no shared state passed between the two call sites).

**Decision:** after the `cve_analyst` phase completes, count hosts where
`run_cve_analyst` actually ran (non-empty `candidates` or `fp_products`), and
pass that count into `ConsultLedger`'s construction to proportionally reduce
the consult budget — e.g. `consult_budget(live_hosts) - floor(cve_analyst_hosts / 10)`,
floored at the existing `max(1, ...)`. Single call-site change in
`orchestrator.py`; both modules' internals stay untouched.

## 5. SP-C — Strix as a commanded exploit-automation executor

Research summary (full detail from the dedicated research pass, condensed):
`usestrix/strix` (Apache 2.0, PyPI `strix-agent`) is **not a single-shot tool
and not a persona** — it is its own independent agent loop with its own LLM
(bring-your-own-key, no published cost/budget model), its own Docker sandbox
(`ghcr.io/usestrix/sandbox:latest`, not amaterasu's Kali arsenal container),
and its own toolkit (Caido proxy, headless browser, Python exploit sandbox,
SAST/DAST). It is invoked purely via CLI
(`strix --target <url> --non-interactive --instruction-file <roe.md>`),
writes results to `strix_runs/<run-name>/`, and has no mechanism to receive
amaterasu's persona/skill context beyond free-text `--instruction`.

### 5.1 Decision: new terminal phase, not a tool or a persona

Model Strix as a new `arsenal/tools.yaml` entry of a distinct `engine` kind
(`engine: container-agent`) that `runner.py` dispatches as a bounded
subprocess, invoked from a new, **opt-in** terminal phase token
(`strix_exploit`), run after `validate` — not folded into `hunt`/`auth_hunt`.
It receives only already-triaged, in-scope, high-confidence candidates from
`rank`/`cve_analyst` ("commanded," never loose on raw scope), matching the
SP-C framing in the original one-line mention.

### 5.2 Required safety work (non-negotiable, not a checkbox)

Strix has **no enforced scope mechanism** of its own (only free-text
`--instruction`), can trigger third-party webhooks/email mid-scan, and
offers filesystem-write auto-fix/PR generation on local-directory targets.
Four concrete gates, each mapping to amaterasu's existing three safety
layers plus one new one:

1. **Pre-dispatch scope gate**: every `--target` value passed to Strix is
   resolved and checked against `ScopeGate.allows()` before invocation,
   exactly like any other tool call — Strix will not refuse an out-of-scope
   target on its own.
2. **Target-type restriction**: never pass a local-directory target (only
   URL/domain/API-spec) — hard config default, not documentation, to
   disable its writable-filesystem auto-fix capability entirely.
3. **Egress bridging (new work, concrete task)**: Strix drives its own
   Caido proxy and browser internally; these must be pointed at amaterasu's
   egress mesh (proxy env vars into its sandbox container, or shared Docker
   network with the `proton-egress`/`amaterasu-arsenal-scan` services)
   *before* it ever touches a real target — the same class of bug already
   fixed twice for Burp and chrome-devtools-mcp (`project_burp_egress_ip_leak`,
   `project_chrome_mcp_ip_leak` in project memory). This is its own
   implementation task, not a side effect of wiring the phase in.
4. **Mandatory post-PoC scope audit + validate.py gate**: `strix_runs/<run-name>/`
   output runs through `scope_gate.scope_audit()` (mandatory) and then the
   **existing** `validate.py` 7-Question Gate before any finding is
   promoted. Strix's own "PoC-validated" marketing claim is never trusted
   directly — this mirrors the repo's standing principle that an agent's
   self-assessment is not evidence (why the 7-Q gate exists at all).

`requires_confirmation: true` by default in the registry entry (same gate
sqlmap/msfconsole already use), with no auto-run path.

### 5.3 Cost/time control

No token-level budget lever exists for Strix (opaque internal LLM spend).
Control blast radius with a hard wall-clock timeout around the subprocess
(same pattern already used for amaterasu's own hunts), not a token cap.

### 5.4 Health/doctor

A minimal container-health check (image present, container starts, one
canary target) parallel to SP-A's work but not reusing its full preflight
probe architecture (see §2 — not justified for one opt-in phase used on a
narrow candidate list, versus SP-A's 35 always-on tools).

## 6. Testing

- SP-B item 1 (bundle SCA): unit tests on the new fingerprinter against
  fixture bundles with known-version library signatures; a negative test
  for bundles with no recognizable library.
- SP-B item 2 (`endpoint_matrix` host_tech): unit tests confirming existing
  callers (no `host_tech` passed) are byte-identical to current output;
  new tests for tech-conditioned rules.
- SP-D item 1: a test reproducing the exact "hollow promotion" scenario
  (candidate delta with `surface_reached=False`) asserting it no longer
  returns `"confirmed"`.
- SP-D item 2: a test asserting an out-of-catalog token logs the new event
  without changing `canonical_finding_class`'s return value.
- SP-D item 3: a test asserting `ConsultLedger`'s budget shrinks when
  `cve_analyst_hosts` is non-zero, floored at the existing minimum.
- SP-C: this phase cannot be unit-tested against the real Strix binary in
  CI (external Docker image, external LLM key) — mock the subprocess
  boundary (same `exec_fn` injection pattern `arsenal/runner.py` already
  uses for every other tool) and test the scope-gate/egress-bridge/
  validate-gate wiring deterministically; a real live-Strix run is a
  manual acceptance step, not a CI test.

## 7. Acceptance

- SP-B/SP-D: unit-test green + one live recon/fingerprint/hunt run showing
  (a) at least one `js_libs` match on a JS-heavy target, (b) the hollow-
  promotion count (`candidate_promoted` without `surface_reached`) drops to
  zero on a rerun of a previously-measured hollow-promotion run.
  Measure the SAME `targets/trip-focus/src.trip.com`-style run SP-A's §1
  used, if state is still available, or a fresh comparable run otherwise.
- SP-C: one live, confirm-gated `strix_exploit` run against a single
  deliberately-vulnerable staging target (not a real program) with the
  egress leak-test (`docs/egress-bringup.md` §4 pattern) re-run against
  Strix's own container before any real-target use is authorized.
