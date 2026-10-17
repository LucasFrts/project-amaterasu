# Final Evolution (SP-B + SP-D + SP-C) — implementation plan

Design: `docs/superpowers/specs/2026-10-16-final-evolution-design.md`

Three independent task families (different files, no shared state) — safe
to implement in parallel. Each follows TDD: write the failing test first,
confirm it fails for the right reason, implement, confirm green.

---

## Family 1 — SP-B surface depth (2 tasks)

### Task 1.1: Bundle SCA (library/version fingerprinting)

**Files:**
- Modify: `agent/js_api_miner.py` (add `mine_library_versions(bundle_text) -> dict[str, str]`)
- Modify: `agent/orchestrator.py` (wire the new fn's output into `fp["server"]["versions"]["js_libs"]` at the same call sites that already call `mine_bundles`/`catalog_to_surface` — `orchestrator.py:996-1017` fingerprint loop and `_js_catalog_seed_surface` at `:2488-2491`)
- Create/modify: `agent/tests/test_js_api_miner.py` (new test cases)

**Steps:**
1. Write failing tests: fixture bundle strings containing known version-signature patterns for jQuery (`jQuery v1.2.3`/`/*! jQuery v1.2.3`), Angular (`angular.version = {full: "1.2.3"}`), Lodash (`/**\n * @license\n * Lodash <4.17.21>`), Moment (`moment.version="2.29.1"` style) — assert `mine_library_versions` returns `{"jquery": "1.2.3", ...}`. Add a negative test: a bundle with no recognizable signature returns `{}`.
2. Run — confirm fails (function doesn't exist yet).
3. Implement `mine_library_versions` as a small regex table (5-8 common libraries is enough — this is deliberately narrow, not a full `retire.js` port). Pure function, no I/O.
4. Wire into orchestrator: at both existing `js_api_miner` call sites, after calling the existing endpoint-mining functions on the same bundle text, also call `mine_library_versions` and merge results into `fp["server"]["versions"]["js_libs"]` (new sub-key; don't touch existing `versions` entries from nmap/wappalyzer).
5. Add an orchestrator-level test asserting a fixture target with a known-library bundle ends up with `fp["server"]["versions"]["js_libs"]` populated after the fingerprint phase.
6. Run `python3 -m pytest agent/tests/test_js_api_miner.py agent/tests/test_orchestrator.py -q` — green.

**Live acceptance, 2026-10-17** (design §7's "at least one `js_libs` match
on a JS-heavy target"): real run —
`python3 -m amaterasu.agent.orchestrator localhost --scope eval/scope/juice-shop
--egress off --target-base http://localhost:3000 --phases recon,fingerprint
--burp off --out-dir targets/sp-b-accept` against `targets-juice-shop-1`
(this repo's own staging Angular app, port-published to `127.0.0.1:3000`
per `eval/targets/docker-compose.yml`). Real network, no mocks.

- stdout: `js-catalog: mined 6 bundles -> 62 endpoints, 120 surface items`.
- Persisted result, `targets/sp-b-accept/localhost/localhost/state.json`:
  `fingerprint.server.versions.js_libs == {"jquery": "2.2.4"}` — jQuery
  2.2.4 is the exact version juice-shop actually serves
  (`cdnjs.cloudflare.com/ajax/libs/jquery/2.2.4/jquery.min.js`, confirmed
  by fetching that URL directly and running `mine_library_versions` on it
  standalone — same result, `{"jquery": "2.2.4"}`), and `_merge_js_libs`
  confirmed additive (a fixture `fp` with a pre-existing `nginx` version
  entry kept it untouched after merging).
- The fingerprint-phase `sourcemaps: 0` in this same run is NOT a bug: this
  target's `.js.map` URLs all return the SPA's `index.html` fallback (same
  3748 bytes each), i.e. it genuinely serves no real sourcemaps — confirmed
  by fetching `runtime.js.map`/`main.js.map`/`vendor.js.map` directly. The
  recon-phase catalog path (which found the js_libs match) mines bundles
  directly, independent of sourcemaps, which is why it still succeeded.
- Separately, this run surfaced a PRE-EXISTING, unrelated bug: the HOST's
  `httpx` on `$PATH` resolves to a different `httpx` package (not
  ProjectDiscovery's), so `httpx-fp` fails with `Error: No such option
  '-u'` under `--egress off` (HOST_EXEC). Correctly caught and disabled by
  the SP-A runtime alarm (`tool_degraded`, `disabled_for_run: true`) — not
  a new issue, not in this family's scope to fix, noted for the record.

### Task 1.2: Port/version intel → `endpoint_matrix`

**Files:**
- Modify: `agent/endpoint_matrix.py` (`endpoint_vuln_classes` signature + logic)
- Modify: `agent/tests/test_endpoint_matrix.py` (or wherever its tests live — locate via `grep -rn endpoint_vuln_classes agent/tests/`)

**Steps:**
1. Write failing test: call `endpoint_vuln_classes(..., host_tech=None)` and assert output is byte-identical to today's (no `host_tech` param passed = no behavior change) — this is the regression guard, write it FIRST.
2. Write failing test: call with `host_tech={"tech": ["nginx"], "versions": {"nginx": "1.18.0"}}` for an endpoint with no path-based class, and assert a tech-conditioned class now appears (pick one concrete rule to start: a known-CVE-bearing nginx/apache/openssl version bump the tier, OR a bare high port with no HTTP service classed as a distinct "exposed-service" class).
3. Run — confirm both fail appropriately (first for wrong reason = bug in test, second because the param doesn't exist).
4. Implement: add `host_tech: dict | None = None` param to `endpoint_vuln_classes()`. When present, append tech-conditioned classes on top of existing URL-shape classes — additive only, never remove an existing class.
5. Find the caller(s) (`grep -rn "endpoint_vuln_classes(" agent/`) and thread the host's `fp["server"]["tech"]`/`versions` through at the one or two call sites inside the fingerprint/triage phase where both the endpoint and the host's `fp` are already in scope.
6. Run the full `agent/tests/test_endpoint_matrix.py` suite — green, including the byte-identical regression test.

---

## Family 2 — SP-D hunter precision (3 tasks)

### Task 2.1: Evidence floor ("hollow promotion" fix)

**Files:**
- Modify: `agent/orchestrator.py` (`_lead_outcome`, ~line 400-418, and wherever the hunt reply contract/schema is defined — likely near `agent/dispatch.py` or the hunt persona's expected-reply parsing)
- Modify: `agent/tests/test_orchestrator.py`

**Steps:**
1. Write failing test: construct a `data` dict with `cands_after > cands_before` but `surface_reached` absent/False, call `_lead_outcome(...)`, assert the result is NOT `("confirmed", "candidate_promoted")` — it should fall through to whatever `no_progress`/`no_candidate` path applies today.
2. Write a companion test: same `cands_after > cands_before` WITH `surface_reached=True` still returns `("confirmed", "candidate_promoted")` — the positive case must keep working.
3. Run both — first should currently FAIL (today's code promotes regardless), second should currently PASS.
4. Implement: change the promotion branch to `if cands_after > cands_before and data.get("surface_reached"): return ("confirmed", "candidate_promoted")`.
5. Confirm the hunt persona's reply contract actually sets `surface_reached` — grep the hunt prompt/parsing code for this field; if it doesn't exist yet in the reply schema, add it (the SP-A §1 numbers already name this exact concept as a measured metric, so the data almost certainly already exists somewhere in the reply — likely needs threading from wherever it's computed into the `data` dict passed to `_lead_outcome`, not inventing a new concept).
6. Run `python3 -m pytest agent/tests/test_orchestrator.py -q` — green.
7. **Acceptance** (manual, not CI): rerun a known previously-hollow-promoting scenario (or a `--mock` fixture reproducing the SP-A §1 pattern) and confirm promoted-without-surface-reached count is now 0.

**Live acceptance, 2026-10-17**: real `--phases hunt` run (`python3 -m
amaterasu.agent.orchestrator localhost --scope eval/scope/juice-shop
--egress off --target-base http://localhost:3000 --phases hunt --burp off
--out-dir targets/sp-b-accept`), reusing the real recon/fingerprint state
from Task 1.1's acceptance run (120 crawl leads already seeded). Real
DeepSeek LLM calls throughout — not `--mock`, not a synthetic fixture.
~7.5 min wall time, genuinely active (SQLi/XSS/password-reset probing
against juice-shop logged via real `shell`/`mcp__replay__replay` tool
calls).

Measured from `targets/sp-b-accept/localhost/events.jsonl`: **16
`hunt_verdict` events, 12 `confirmed`/`candidate_promoted`, 4
`capped`/`no_candidate`. All 16 carry `surface_reached: true`** — zero
hollow promotions (a `candidate_promoted` outcome with `surface_reached`
absent/false) on a real run, which is the exact §7 criterion ("the
hollow-promotion count ... drops to zero"). SP-A's own historical baseline
(§1 of the SP-A design doc) measured 24/85 promotions with
`surface_reached=False` before this fix existed; this run shows 0/16
after it, on real (not synthetic) hunt traffic.

### Task 2.2: Vuln-class taxonomy drift telemetry

**Files:**
- Modify: `agent/vuln_catalog.py` (`normalize_vuln_class`)
- Modify: `agent/tests/test_vuln_catalog.py`

**Steps:**
1. Write failing test: call `normalize_vuln_class("totally_unknown_class")`, assert the RETURN VALUE is unchanged (still passes through — this is the regression guard for the deliberate design decision in §2/§4.2 of the design doc), but ALSO assert a `vuln_class_unrecognized` event was logged (inject a fake event-log sink, assert it was called with the raw token + caller context).
2. Run — confirm fails (no logging exists yet).
3. Implement: add the one-line logging call inside `normalize_vuln_class` when the result falls outside `CANONICAL_CLASSES`, using whatever event-log mechanism `agent/` already uses elsewhere (grep for `elog.subsystem` or similar — the SP-A work added telemetry patterns like this, e.g. `msf_match` subsystem logging mentioned in the Group C audit).
4. Run `python3 -m pytest agent/tests/test_vuln_catalog.py -q` — green.
5. Optional: add a one-line summary in `agent/cost_report.py`'s output (count of `vuln_class_unrecognized` events in a run) — check if `cost_report.py` already has a pattern for surfacing named-subsystem counts (it does, per the Group C audit's mention of `msf_match` tracking) and follow it.

### Task 2.3: CVE-analyst / senior-consult budget coordination

**Files:**
- Modify: `agent/orchestrator.py` (the `cve_analyst` phase dispatch around line 1376, and `ConsultLedger` construction around line 1435)
- Modify: `agent/tests/test_consult.py` (or wherever `ConsultLedger`/`consult_budget` is tested)

**Steps:**
1. Write failing test: construct `ConsultLedger` (or call `consult_budget`) with a `cve_analyst_hosts` parameter > 0, assert the resulting budget is lower than calling it with `cve_analyst_hosts=0` for the same `live_hosts`, floored at the existing `max(1, ...)`.
2. Run — confirm fails (param doesn't exist).
3. Implement: add an optional `cve_analyst_hosts: int = 0` param to `consult_budget()` in `agent/config.py`, e.g. `max(1, ceil(live_hosts / 5) - floor(cve_analyst_hosts / 10))`. Thread it through `ConsultLedger.__init__`.
4. In `orchestrator.py`, after the `cve_analyst` phase completes (around line 1376), count hosts where `run_cve_analyst` actually ran (non-empty `candidates` or `fp_products` — check the exact condition at `cve_analyst.py:46`), and pass that count into the `ConsultLedger` construction at line 1435.
5. Run `python3 -m pytest agent/tests/test_consult.py agent/tests/test_orchestrator.py -q` — green.

---

## Family 3 — SP-C: Strix commanded-exploit phase

This is the largest, riskiest family — do it last, and treat the egress-
bridging sub-task as its own checkpoint before any live Strix invocation.

### Task 3.1: Registry entry + scope-gated dispatch skeleton

**Files:**
- Modify: `arsenal/tools.yaml` (new `strix` entry, `engine: container-agent`, `safety: exploit`, `requires_confirmation: true`)
- Modify: `arsenal/runner.py` (recognize the new `engine` kind; dispatch as a bounded subprocess rather than the existing `docker exec` shell-command path — `strix` runs as its own top-level process that itself talks to Docker, not something exec'd inside the Kali arsenal container)
- Create: `agent/tests/test_strix_dispatch.py`

**Steps:**
1. Write failing test: registry loads the new `strix` tool card; assert `requires_confirmation: true`, `safety: exploit`, and that calling the runner without `--confirm` refuses it (exit 126, same pattern as sqlmap/msfconsole today — follow `arsenal/tests/test_registry.py`'s existing confirm-gate assertions for those two as the template).
2. Run — confirm fails (card doesn't exist).
3. Add the registry card. Mirror msfconsole's `when_to_use`/`what_for`/`avoid_when` fields; `invoke` is a template string with `{target}`, `{instruction_file}` placeholders following `strix --target {target} --non-interactive --instruction-file {instruction_file}`.
4. In `runner.py`, add the `engine: container-agent` branch: validated target goes through `scope_check()` exactly like every other `scope_required: true` tool (no new code needed here IF the existing scope-gate call is engine-agnostic — verify this, don't assume) before the subprocess is ever invoked. Target-type restriction (§5.2.2 of the design): reject (or normalize away) any target value that looks like a local path rather than a URL/domain/API-spec string — add a small guard.
5. Run the new test file — green.

### Task 3.2: Egress bridging (checkpoint — do not skip) — STATUS: DONE, 2026-10-17

**Fixed.** `STRIX_DOCKER_SANDBOX_NETWORK=docker_default` was the wrong
network choice — it has a normal gateway route to the internet, so a leak
is always one misconfiguration away. The actual fix (`arsenal/strix_bridge.py`,
committed): a DEDICATED `--internal` docker network
(`strix-egress-internal`) that has NO route to the internet at all,
enforced by the docker network driver itself — a bare bypass attempt gets
"Network is unreachable", never an IP, even if every other step below is
skipped or misconfigured. `amaterasu-haproxy` joins that same network
(giving the sandbox a path THROUGH it, never around it), and Caido's own
`createUpstreamProxyHttp` GraphQL mutation chains the sandbox's traffic
through `amaterasu-haproxy:8888`.

Verified repeatable: 3/3 consistent VPNGate pool IPs (`219.100.37.x`)
manually, then confirmed again through the real `run_tool('strix', ...)`
→ `run_container_agent()` code path end-to-end (exit 0, $0.0275, zero
bridge errors) — not just manual docker commands.

Below is the original (now superseded) BLOCKED finding, kept for the
record of what was tried first and why it didn't hold:

~~### Task 3.2: Egress bridging (checkpoint — do not skip) — STATUS: BLOCKED, real leak confirmed~~

**2026-10-17 finding** (see `arsenal/tools.yaml`'s `strix` entry comment for
the full writeup): both halves of the originally-proposed mechanism DO
exist and DO work individually —

- `STRIX_DOCKER_SANDBOX_NETWORK=docker_default` genuinely attaches the
  sandbox container to amaterasu's egress mesh network (confirmed: the
  sandbox landed at the expected IP on `docker_default`).
- Caido genuinely supports upstream HTTP-proxy chaining via its own
  GraphQL API (`createUpstreamProxyHttp(input: {connection: {host, port,
  isTLS}, ...})`) — confirmed by live schema introspection and by actually
  calling the mutation successfully against `amaterasu-haproxy:8888`.

But a live outbound request from inside the sandbox through that chain
did NOT consistently reach the VPNGate pool: one attempt returned the
REAL HOST IP (`186.226.126.11`) — a genuine leak — and an identical repeat
attempt minutes later returned haproxy's own internal container IP
(`172.22.0.6`, a malformed/non-proxied response), from the exact same
command. Env-var-based proxying into this sandbox is unreliable at best,
leaks at worst — the same root cause already fixed twice before for Burp
and chrome-devtools-mcp (an app-level proxy setting is not an enforced
control).

**Next step, NOT started**: apply the same fix pattern already proven for
`amaterasu-arsenal` itself — a firewall-level seal (`iptables` with
`OUTPUT DROP` default, explicit allows for loopback/established/DNS/
haproxy only) applied to the strix sandbox container after Strix creates
it, rather than relying on env vars. Open question, unconfirmed: does the
sandbox container Strix creates have `NET_ADMIN` (required to run
`iptables` inside it)? If not, this needs either (a) patching Strix's own
`docker_client.py` container-create call (a fork/patch of a third-party
tool — heavier commitment), or (b) sealing from the HOST/docker-network
level instead (e.g. a `docker network` with egress restricted by the
host's own iptables rules targeting the sandbox's container IP, applied
dynamically since the IP isn't known until the container starts).

**Mandatory manual leak test, still required before Task 3.3/3.4**: same
pattern as `docs/egress-bringup.md` §4, repeated multiple times (not
once — this round's flakiness means a single passing test is not
sufficient evidence) until the result is consistently a VPNGate pool IP,
never the real host IP and never a malformed response.

Do not append the planned §5 to `docs/egress-bringup.md` until this
actually passes reliably — document the leak-test METHOD there once it
does, not a method that "sometimes" works.

### Task 3.3: Output → scope-audit → validate.py wiring

**Files:**
- Create: `agent/strix_integration.py` (parses `strix_runs/<run-name>/` output into amaterasu's candidate/finding shape)
- Modify: `agent/orchestrator.py` (new `strix_exploit` phase token in `PHASES`, dispatched after `validate`)
- Create: `agent/tests/test_strix_integration.py`

**Steps:**
1. Write failing test: given a fixture `strix_runs/<run>/` directory (or its JSON/markdown report shape — check Strix's actual output format before fixturing it, per Task 3.1's verification step), `strix_integration.parse_findings()` returns candidate dicts in amaterasu's existing finding shape (same shape `validate.py` already consumes — check its input contract).
2. Run — confirm fails.
3. Implement the parser (pure function, no I/O beyond reading the fixture path).
4. Write a second failing test: `strix_integration.run()` (or wherever the phase's top-level function lives) calls `scope_gate.scope_audit()` on every parsed candidate's touched hosts BEFORE calling `validate.py`'s gate — assert an out-of-scope candidate is dropped and never reaches validate. Implement.
5. Add `strix_exploit` to `config.py`'s `PHASES` list, opt-in only (not in the default `--phases` set — must be explicitly named), dispatched after `validate` in `orchestrator.py`'s phase machine.
6. Add a wall-clock timeout around the Strix subprocess invocation (Task 3.1's dispatch code) — reuse whatever timeout pattern amaterasu's own hunt phases already use for bounding a stuck call.
7. Run `python3 -m pytest agent/tests/test_strix_integration.py agent/tests/test_orchestrator.py -q` — green.

### Task 3.4: Acceptance (manual, not CI) — STATUS: DONE, 2026-10-17

**Run**: `run_tool('strix', 'http://juice-shop:3000', confirm=True,
egress='proxy', extra_args=['--max-turns', '60'])` against
`targets-juice-shop-1` — this repo's own deliberately-vulnerable staging
app (already present for `eval/`, not a real program), reachable only
after connecting it to `strix-egress-internal` alongside `amaterasu-haproxy`.

**Leak test, re-confirmed immediately before the run, against the actual
sandbox container for this run (not a separate smoke test)**:
- Bypass attempt (proxy env explicitly unset): `[Errno -3] Temporary
  failure in name resolution` — blocked, no IP.
- Legit path (Caido's configured upstream, unset again by this run):
  `219.100.37.239` — a VPNGate pool IP, never the real host IP.

**Result**: 18 findings — 4 CRITICAL, 6 HIGH, 8 MEDIUM. Wall time ~26 min
(1538s), cost $0.6726 (DeepSeek, well inside `--max-budget 5`). Juice
Shop's own challenge tracker independently confirmed real exploitation
mid-run (`info: Solved 2-star weakPasswordChallenge`), not just an LLM's
self-report. Headline finding: "JWT forgery to administrator via HS256
public-key confusion and alg:none acceptance" (critical) — a real,
specific, exploitable auth bypass, not a generic/speculative finding.

**Task 3.3 wiring, verified against this REAL output** (not a synthetic
fixture): `ingest_strix_run('strix_runs/juice-shop-3000_a3a7', sd, scope)`
→ `{'total': 18, 'promoted': 18, 'out_of_scope': 0, 'skipped': 0}`. All 18
severities ingested matched the reported 4C/6H/8M breakdown exactly. The
real `vulnerabilities.json` schema matched the one inferred from strix's
`create_vulnerability_report` tool source with zero field surprises.

SP-C is now fully closed: Task 3.1 (registry+dispatch), 3.2 (egress
bridge, real fix after the initial leak), 3.3 (hypothesis ingestion), 3.4
(this acceptance run) all done and verified against real strix output,
not mocks alone.

---

## Suggested execution order

Families 1 and 2 have no dependency on each other or on Family 3 — implement
in parallel. Family 3 should start only after Families 1-2 are green (not a
hard technical dependency, just keeps review surface manageable), and Task
3.2 (egress bridging) is a hard gate before Task 3.3/3.4 — do not parse or
promote any Strix output, let alone run it against a real target, before
the leak test passes.

---

## Final whole-suite verification, 2026-10-17

A single, complete, un-split run of the full `agent/tests` suite —
`python3 -m pytest agent/tests --timeout=150 -q` — against the final state
of every commit in this plan:

```
1676 passed, 1 warning in 444.62s (0:07:24)
```

Zero failures, zero timeouts. This supersedes two earlier, misleading
partial results from the same session: a `--timeout=10` sweep that
reported "18 failed, 1658 passed" (those 18 were legitimately slow
integration tests, confirmed by re-running them alone with a 120s timeout
— all 18 passed), and an even earlier finding (now corrected in project
memory, `project_consult_orchestrator_test_hang.md`) that mistook several
tests' real-but-finite network/LLM latency for an infinite hang, based on
probing with only an 8-20s timeout. Both were timeout-length artifacts of
the *test runner*, not defects in the code this plan shipped.
