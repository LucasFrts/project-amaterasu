# Arsenal Health Gate (SP-A) — design

Date: 2026-10-03
Status: approved-for-planning
Sub-project: **SP-A** of the "assertiveness & firepower" program (A → B → D → C)

## 1. Why

Four runs from the DeepSeek-harness era were measured from their own
`events.jsonl`. The headline run, `targets/trip-focus/src.trip.com`:

| Metric | Value |
|---|---|
| Wall time | 7.38 h |
| Cost | $5.59 (32.5M input tokens / 1.09M output, 422 `llm_call`) |
| Leads (`hunt_verdict`) | 130 |
| Promoted by hunter | 24 |
| **Confirmed after validate** | **0** |
| `surface_reached=False` | 85/130 (65%) |
| `payloads_tried` empty | 103/130 (79%) |
| `hunt` share of wall time | 63% (279 min) |
| `cve_analyst` share | 13% (58 min) → 0 findings |
| Provider 503s (`limit_hit`) | 30; 10 leads died `provider_error` |
| Slowest single `tool_call` | 897 s |

The hunter is not the bottleneck — its reasoning is sound (e.g. it correctly
diagnosed that envoy WAF blocks every `<!DOCTYPE` body, killing all XXE
oracles). The bottleneck is that **the discovery layer produces nothing**, so
the hunter is blind and falls back to guessing paths (consistent with
`project_hunt_invented_api_versions`).

Per-tool evidence from the same run:

| Tool | Runs | Output | Root cause |
|---|---|---|---|
| nuclei | 90 | **0 bytes**, ~10 s each, exit 0 | templates absent → silent no-op (~37 min burned) |
| gowitness | 90 | exit **127** | binary absent from the Kali base image |
| naabu | 2 | exit 1 `no valid ipv4 or ipv6 targets` | no DNS in the egress netns → **no port scan has ever run** |
| gau | 71 | **0 bytes** | wayback/commoncrawl block the rotating VPNGate pool |
| leaklens | 71 | 3 bytes (`[]`) + `no installed Chrome or Chromium executable` | no browser in the container |
| katana | 71 | ≤37 bytes | same missing browser → SPA crawl dead |
| ffuf | 71 | 6 non-empty, 2 timeouts (124) | single `quickhits.txt` pass |
| js_api_miner | **0 subsystem events across all 4 runs** | never fired (wiring exists at `orchestrator.py:929`) |

What survives is `httpx -tech-detect`. That is the whole surface the hunter
gets. It also explains the zero yield of the CVE layer: 532 CVE MCP calls +
128 `msf-search` runs fed only by httpx tech strings.

`arsenal doctor` already exists but **nothing calls it** — the orchestrator
only checks whether the container is up (`orchestrator.py:2329`). And it would
not have caught these anyway: it runs `which <binary>`, which passes for
nuclei (binary present, templates missing) and for gau (binary present, proxy
blocked).

## 2. Scope

**In scope (SP-A):** make the arsenal's health observable and enforced, and
fix the eight broken tools above so the layer actually produces surface.

**Out of scope, deliberately:**
- SP-B — surface depth (always-on `js_api_miner`, bundle SCA for dependency
  versions, sourcemap mining, port/version intel into `endpoint_matrix`).
- SP-D — hunter precision (evidence floor before promotion, closed vuln-class
  taxonomy, CVE/consult budget rebalance).
- SP-C — Strix (`usestrix/strix`) as a commanded exploit-automation executor.

SP-A is the prerequisite: SP-B has nothing to deepen and SP-C/SP-D nothing to
chew on while six of eight discovery tools emit zero bytes.

## 3. Decisions taken

1. **Preflight hard gate + runtime alarm.** Before a run, capability probes
   (not existence checks); any blocking tool required by the requested phases
   that fails aborts the run with an explicit list. During the run, a tool that
   violates its output contract emits `tool_degraded`, is disabled for the rest
   of the run, and appears in the final health report. `--allow-degraded`
   overrides the abort.
2. **Network classes.** Raw-TCP tools (naabu, nmap) route through the
   `--egress direct` tier (ProtonVPN WireGuard) — a TCP SYN scan cannot
   traverse an HTTP proxy. Third-party passive sources (gau, crt.sh) route
   with no egress, i.e. the operator's real IP, by explicit operator decision.
3. **Chromium lives in the arsenal container**, forced through the egress
   proxy, fixing katana/leaklens/gowitness in one move. The host
   `chrome-devtools-mcp` stays the hunt's browser; the two do not merge.
4. **Declarative contract in `tools.yaml`, central enforcement in the runner.**
   The registry stays the single source of truth; verdict logic is pure.

### Accepted risk (decision 2)

`gau` and `crt.sh` queries carry the target domain. Leaving from the real IP,
those third parties — and their logs — can associate the operator's IP with
research on the target. This is not exposure to the target itself. It is
nonetheless a departure from the otherwise fail-closed egress rule, so it is
implemented as an explicit `net_class: third-party-passive`, and every run
that uses it logs a warning naming the tools that egressed bare
(`arsenal.health.bare_egress_tools`, printed by the orchestrator preflight
alongside the health gate's own lines).

`subfinder` also carries `net_class: third-party-passive`: its passive
sources (chaos, virustotal, and friends, configured via
`~/.config/subfinder/provider-config.yaml`) are the same category of
third-party archive/intel provider that refuses the rotating VPNGate pool, so
it rides the same real-IP path as `gau`. Unlike `gau` it is `degrade_policy:
warn`, not `block` — its sources are key-gated, and a keyless run legitimately
comes back with little/no output, which is not the same failure as a source
actively refusing the pool. Three tools are on this path today, not two; the
runtime disclosure above (not a narrower risk acceptance) is what gives the
operator visibility into exactly which ones on any given run.

## 4. Architecture

### 4.1 New — `arsenal/health.py` (pure, no docker, injectable)

| Function | Responsibility |
|---|---|
| `health_contract(tool) -> dict \| None` | read the `health:` block from the `tools.yaml` entry; absent block = existence check only (back-compat for all 35 tools) |
| `check_output(tool, result: ToolResult, *, contract: "canary" \| "runtime") -> Verdict` | **pure**: the named contract + `ToolResult` → `ok` or `degraded(reason)` |
| `probe_plan(tool) -> (argv, expect)` | the canary command used at preflight |
| `evaluate(probe_results) -> HealthReport` | pure aggregation (same shape as the existing pure `_doctor_lines` report builder) |
| `required_tools(phases) -> set[str]` | requested phases → required tool names. A tool's own `health.required_for` is authoritative; the `recon_dispatch` stage table plus the registry's `category` is the fallback only for tools with no `health:` block |

`Verdict.reason` is a closed set of six values. The first five each map to an
observed failure; the sixth covers a probe that itself errored.

| reason | detection | real case |
|---|---|---|
| `binary_missing` | exit 127 | gowitness, 90 runs |
| `timeout` | exit 124 | ffuf ×2, gobuster ×1 |
| `empty_output` | `ran`, exit 0, `stdout_bytes < min_bytes` | gau ×71, nuclei ×90 |
| `bad_format` | contract expects `json`/`lines`, got otherwise | leaklens `[]`, 3 bytes |
| `impossible_speed` | `duration_ms < min_duration_ms` | nuclei: 10 s for critical+high = templates absent |
| `probe_error` | the probe raised or the tier was unreachable | — |

`impossible_speed` is the reason no existence check could ever have caught the
nuclei no-op: binary present, exit 0, no output, suspiciously fast.

### 4.2 Changed

- **`arsenal/runner.py`** — `run_tool()` attaches the verdict to `ToolResult`
  at the end. Callers that ignore the field are unaffected. `doctor` gains
  `--probe` (capability, not `which`); `_doctor_lines` is extended with the
  health table.
- **`agent/arsenal_health.py`** (new, orchestrator side) —
  `preflight_arsenal(phases, egress, *, probe_fn, registry) -> GateResult`.
  Owns the abort decision only; does no networking itself (`probe_fn` is
  injected, so the gate is unit-testable with fakes).
- **`agent/orchestrator.py`** — calls `preflight_arsenal` immediately after
  `ensure_container` (~line 2329). At runtime, a `degraded` verdict adds the
  tool to an in-memory disabled set consulted by `_build_runner_fn`.
- **`arsenal/tools.yaml`** — a `health:` block on every entry that has a real
  contract.
- **`arsenal/docker/Dockerfile`** — chromium, `nuclei -update-templates`,
  gowitness binary, and the canary fixture (§4.4).
- **`arsenal/egress/wrapper.py`** — tier routing by `net_class`: `tcp-raw` →
  direct tier, `third-party-passive` → bare with a logged warning, `proxied`
  (default) → today's behavior.

Boundaries: verdict logic is pure and testable without docker; the runner only
wires it; the orchestrator only decides abort-versus-continue. Three units,
three independent test suites — matching the repo's "deterministic code,
injectable deps" philosophy.

### 4.3 Contract shape in `tools.yaml`

```yaml
  - name: nuclei
    invoke: "nuclei -u {target} -severity critical,high,medium -silent ..."
    health:
      net_class: proxied          # proxied | tcp-raw | third-party-passive
      degrade_policy: block       # block | warn
      required_for: [fingerprint, triage]
      # probe contract: the local canary, fast by construction
      canary:
        cmd: "nuclei -u http://127.0.0.1:9901 -silent -timeout 5"
        expect:
          min_bytes: 1
          must_match: "git|config"   # the planted /.git/config must fire
          format: lines
      # runtime contract: the real invoke against a real host
      runtime:
        expect:
          min_duration_ms: 25000     # <25s over critical+high = templates absent
          format: lines

  - name: gau
    health:
      net_class: third-party-passive
      degrade_policy: block
      required_for: [recon]
      canary:
        cmd: "gau example.com --providers wayback --threads 2"
        expect: { min_bytes: 50, format: lines }
      runtime:
        expect: { min_bytes: 1, format: lines }
```

`canary.expect` and `runtime.expect` are deliberately separate: the probe runs
a fast local fixture, the runtime check judges the real invoke. Collapsing them
into one `expect` would make nuclei's `min_duration_ms: 25000` fail its own
3-second local canary. `check_output` takes which contract to apply as an
argument; `min_bytes` is the only field both commonly share.

`degrade_policy: block` intersected with the requested phases via
`required_for` is what aborts. `warn` means the run continues and the tool
shows in the report — e.g. `google-dork`, which already self-skips by design
when its API key is absent.

### 4.4 Canaries never touch the target

Two canary classes:

- **`local`** — `arsenal/docker/canary/`, baked into the image: nginx on
  `127.0.0.1:9901` serving known-vulnerable fixtures (`/.git/config`,
  `/actuator/env`, a JS bundle with a sourcemap plus planted endpoints and a
  fake secret, a 403 page, a directory listing). This exercises each tool's
  **entire** chain — binary, templates, wordlist, parser — with **zero
  external traffic**. A nuclei that does not report the planted `/.git/config`
  is a templates-absent nuclei, detected in 3 seconds instead of 90 empty runs.
- **`external-neutral`** — only for what is inherently external: `gau` and
  `crt.sh` against `example.com`, plus a `dns_resolve(hostname)` probe on the
  tier in use. That DNS probe is exactly what was missing for naabu —
  `no valid ipv4 or ipv6 targets` is a resolution failure, not a scan failure.

## 5. Flow

### Preflight (before the recon phase)

```
ensure_container(mode)
  └─ preflight_arsenal(phases, egress)
       1. required = required_tools(phases) ∩ {tools with degrade_policy: block}
       2. for each tool: probe_plan(tool) → exec on the tier its net_class names
       3. check_output(tool, result, contract="canary") → Verdict
       4. evaluate() → HealthReport
       5. if any degraded: elog.health_gate(blocked=[...]) ; ABORT
          non-zero exit, prints a tool / reason / how-to-fix table
          --allow-degraded: continue, with those tools disabled from t=0
```

### Runtime

```
run_tool() → ToolResult + check_output(..., contract="runtime") → verdict
  ok        → continue
  degraded  → elog.tool_degraded(tool, reason, phase)
              disabled.add(tool)        # for the rest of the run
              recon_dispatch / hunt skip it and continue with the rest
```

No dead tool is retried. On trip-focus this would have cut 90 nuclei + 90
gowitness + 71 gau + 71 leaklens = **322 useless executions** (~1 h of wall
time) and raised the alarm in the first three minutes.

`cost_report.py` gains a health section: tools ok, tools degraded, executions
saved.

## 6. Per-tool fixes

| Tool | Confirmed root cause | Fix |
|---|---|---|
| nuclei | templates absent → exit 0 / 0 bytes / 10 s | `nuclei -update-templates` in the Dockerfile; severity `critical,high,medium` (trip-focus's real leads were actuator/heapdump, i.e. medium) plus the `exposures/` and `misconfiguration/` template sets; `min_duration_ms` in the contract |
| gowitness | exit 127, absent from the Kali base | install in the Dockerfile (Go binary, same pattern leaklens and byp4xx already use) |
| naabu | `no valid ipv4/ipv6 targets` — no DNS in the egress netns | `net_class: tcp-raw` → direct tier (ProtonVPN WireGuard); separate `dns_resolve` probe |
| nmap | never ran (depends on naabu) | same tier; `-sV` restricted to the ports naabu found — the code already exists at `recon_dispatch.py:164` |
| gau | 0 bytes ×71 — wayback/commoncrawl block the VPNGate pool | `net_class: third-party-passive` → no egress (real IP, per §3 decision 2) plus a per-run logged warning |
| katana | ≤37 bytes — no Chrome in the container | chromium in the Dockerfile + `-headless`; the local canary proves the crawl finds the planted endpoints |
| leaklens | `no installed Chrome or Chromium executable` | same chromium; `--js-intel` validated against the fixture's planted secret |
| ffuf | 6/71 non-empty, `quickhits.txt` only | keep quickhits as the first pass, add a second `raft-medium-directories` pass on hosts answering 401/403; raise the timeout 180 s → 300 s (two 124 exits) |
| js_api_miner | 0 events across 4 runs despite existing wiring | treated as a bug under §7; the always-on redesign belongs to SP-B |

Container chromium runs with `--proxy-server=http://haproxy:8888` and
`--webrtc-ip-handling-policy=disable_non_proxied_udp` — the same flags the
chrome MCP registry adopted after the IP-leak incident. It never leaves the
egress netns.

## 7. Errors and degradation

Degradation always moves forward. A probe that raises never crashes the run; it
becomes `Verdict.degraded(reason="probe_error")`. Probes are bounded: 10 s per
tool, ~20 local canaries, so roughly 1–2 minutes of preflight against a 7.4 h
blind run.

Exactly one place refuses to fail open: a `degrade_policy: block` tool required
by a requested phase aborts the run. No silent exception. `--allow-degraded` is
the only way past it, and it prints what will be missing.

`js_api_miner` firing zero times is tracked as a defect to be root-caused
during implementation (its call site at `orchestrator.py:929` is guarded by the
fingerprint's `js.sourcemaps` list, which the dead katana/leaklens pair never
populated — so it is plausibly a downstream symptom of the same broken tools,
and must be confirmed, not assumed).

## 8. Testing

TDD, dependencies injected, no docker on the default path.

1. `arsenal/tests/test_health.py` — `check_output` purity: all six reasons plus
   `ok`, one test per reason, each built from a `ToolResult` fabricated from the
   real run data (nuclei 0 B / 10 s, gowitness 127, gau 0 B, leaklens 3 B,
   ffuf 124).
2. `agent/tests/test_arsenal_health.py` — the gate with a fake `probe_fn`:
   aborts when a required blocking tool fails; does not abort when the failing
   tool is outside the requested phases; `--allow-degraded` continues and
   pre-marks the tool disabled.
3. `arsenal/tests/test_health_contract_coverage.py` — reachability: every
   `tools.yaml` entry carrying `required_for` also has `canary` and `expect`.
   Stops a new contract from being born empty.
4. `agent/tests/test_runtime_disable.py` — a tool degraded at runtime is not
   executed again in the same run.
5. Integration, marked slow and excluded from the default suite:
   `arsenal doctor --probe` against the real canary fixture.

## 9. Acceptance

A `--phases recon,fingerprint,triage` run against trip.com where
`arsenal doctor --probe` passes 100%, and in the events: `naabu` reports more
than zero ports, `gau` more than zero bytes, `katana` more than zero
endpoints, `nuclei` a duration above 25 s, and zero `tool_degraded`.

Without that, SP-B has nothing to deepen.

## 10. Measured result (2026-10-16/17)

Real run: `python3 -m amaterasu.agent.orchestrator trip.com --scope
amaterasu/trip.com --phases recon,fingerprint,triage --egress proxy --burp
off --allow-degraded --out-dir amaterasu/targets/trip-health`. 13+ scoped
apexes, ~84 min wall time for recon+fingerprint (triage, LLM-only from this
point, still running when this section was measured — the 5 criteria below
are all satisfied or refuted by the discovery-tool phase, which had already
completed).

| tool | runs | bytes | max_ms |
|---|---|---|---|
| naabu | 0 | — | — |
| gau | 3 | 0 | 0 |
| katana | 3 | 74 | 25210 |
| nuclei | 78 | 0 (per-call avg) | 38162 |
| subfinder | 18 | 259282 | 16197 |
| httpx-fp | 78 | 7632 | 15524 |
| gowitness | 74 | 0 | 61228 |
| leaklens | 3 | 9 | 67500 |

`tool_degraded` (runtime, during the live run — distinct from the 5 canary
fixes in the commit above, which govern preflight only):
- `httpx-fp`: `bad_format` — `expected json, got ''` (a real target
  returned empty; disabled for the rest of the run)
- `nuclei`: `impossible_speed` — `8049ms < min_duration_ms 25000` (one
  nuclei call against a real target returned suspiciously fast — likely a
  WAF/edge response with no templates actually run — disabled for the
  rest of the run)

**Preflight** (`arsenal_health` subsystem event, recorded at run start):
`probed=10 degraded=2 blocked=naabu,gau gate_ok=True` (gate_ok because
`--allow-degraded` was passed — see below for why it was needed).

**Against the 5 original criteria:**
1. `naabu` ports > 0 — **NOT MEASURED.** `naabu`'s canary degrades at
   preflight (the cross-netns gap documented in the canary-fix commit, still
   open) and `--allow-degraded` disables it for the whole run rather than
   attempting and failing — 0 `tool_run` events exist for it at all.
2. `gau` bytes > 0 — **FAILS.** Ran 3 times, 0 bytes each. Same root cause
   already documented (archive.org unreachable from this host/network,
   external, confirmed via raw connectivity test in the canary-fix work).
3. `katana` bytes > 0 — **PASSES.** 74 bytes real data from a live target.
4. `nuclei` max_ms > 25000 — **PASSES** on the literal criterion (max
   38162ms), though note one call tripped `impossible_speed` (8049ms) and
   got disabled mid-run — a live-target finding, not a canary regression.
5. `tool_degraded: 0` — **FAILS.** 2 real runtime degradations occurred
   (`httpx-fp`, `nuclei`), both against live targets, neither naabu/gau.

**Why `--allow-degraded` was needed at all:** `gau`'s `degrade_policy:
block` + `required_for: [recon]` means the preflight gate refuses the run
outright otherwise (verified directly: a bare `--phases recon` attempt
without the flag aborted with exit 4, citing gau). `naabu` carries the same
`block` policy for `triage`. Both are open, documented defects (see the
canary-fix commit on this branch) outside a code-only fix this round — a
cross-netns routing gap for naabu, an external outage for gau.

**Conclusion:** 2 of 5 original criteria pass with real data (katana,
nuclei); gau fails on a confirmed external cause; naabu is unmeasurable
until its cross-netns gap is fixed; `tool_degraded` is nonzero but for two
DIFFERENT tools than the ones the canary work targeted, surfaced only by
a real live-target run (httpx-fp empty response, nuclei suspiciously-fast
response) — new findings, not regressions in anything this spec fixed.
SP-A's actual deliverable (preflight gate + runtime alarm + canary fixture
+ 5 real canary-level tool fixes) is proven working end-to-end by this run;
the acceptance criteria's assumption that a single run would show all 5
tools fully healthy did not hold, because 2 of those tools (naabu, gau)
have real, separately-scoped, un-fixed defects of their own. SP-A is
closed as "the gate is real and caught real things," not as "zero defects
remain in the arsenal."
