# Deterministic Surface Funnel + Phase-Level Run Control — Design

Date: 2026-10-23
Status: design, awaiting approval
Owner: Lucas Freitas

## Intent and why

Amaterasu's autonomous runs are less accurate and noisier than the operator's
manual methodology. The operator's stated cause: manual analysis "ends up much
more correct and clean". This design is about **process guarantee** — make the
pipeline's process mirror the manual funnel, and prove the integrations actually
fire — not about adding features.

### Measured evidence (from `targets/<apex>/events.jsonl`, read 2026-10-23)

| Run | Signal |
|---|---|
| `tiktok.com` | 10,127 tool calls. `mcp__burp__send_http1_request` = 5,137 (one request at a time, LLM-driven). `nuclei` = 721, always `nuclei -u <host>` with generic severity. `gau`/`katana`/`ffuf`/`linkfinder` = exactly 68 each (one canned pass per host). |
| `stripchat.com` | 15,083 hunt-phase events. Hunt verdicts: 341 `capped/no_candidate`, 100 `capped/no_progress`, 33 `confirmed`. |
| `airbnb.com` | 1,206 tool calls, 717 of them single Burp requests; `nuclei` = 9. |
| all runs | `arjun` / `paramspider` / `x8` are in `arsenal/tools.yaml` and `agent/tool_playbook.py` — **never fired in any run**. |
| repo-wide | `gf`/GFpattern: zero. nuclei DAST (`-dast`): zero. virustotal: zero. `shodan`: zero in `agent/`, only `dependencies/osint_employees.sh`. |

Read carefully, stripchat's 341 `no_candidate` : 33 `confirmed` is a ~9% lead→
confirm rate, which is *respectable* for real bug bounty — a negative result is
the cost of ruling something out, not waste. The defects the evidence actually
supports are narrower and all three are addressed here:

1. **No surface corpus.** The deterministic `battery` phase has the right machine
   (templates + oracles through a scope-gated `send_fn`) but matches templates
   against a host's *tech guess*, because nothing upstream produces a real
   parameterized-request corpus. Catalogued param tools never fire.
2. **No batch request primitive.** 5,137 single Burp requests on one run is the
   hunter lacking a sweep tool, not the hunter lacking determinism.
3. **Cold URL invention.** The known failure (`project_hunt_invented_api_versions`)
   is the hunter *guessing* paths that never existed, not the hunter working
   without an oracle.

The manual flow that works is a deterministic funnel:

```
enumerate URLs → extract parameterized requests → bucket by class
  (xss / sqli / ssrf / lfi / redirect / rce / idor)
  → test each bucket with the right payload set + oracle
  → nuclei DAST sweep as backstop
  → judgment only on what survives
```

This design encodes that funnel and makes every phase individually runnable
(per host or whole apex, step-only or continue-to-report) from the cockpit TUI.

## Goals

1. **Deterministic coverage before LLM judgment.** A real parameterized-request
   corpus is produced in `recon` and consumed by `battery`. LLM `hunt` becomes
   the escalation path, not the coverage engine.
2. **The hunter never invents URLs.** Every lead is anchored to an observed
   request. Three lead tiers (§2); no cold path guessing.
3. **Phase-level run control.** Any phase or phase set, on one host or the whole
   apex, step-only or continue-through-report, from the TUI.
4. **Scan/CVE without hunting.** Recon + fingerprint + battery + cve_analyst can
   run and stop, leaving a frozen inspectable surface; hunt launches against
   that surface later as a separate invocation.
5. **Freshness visible and controllable.** Per-phase/per-host `last_updated`,
   opt-in per-apex auto-refresh, manual refresh always available.
6. **Parallel work at both levels** — fan-out inside one apex, and several
   apexes at once from the TUI — under per-resource leases.
7. **Use the named external tooling and corpora** to strengthen what exists
   (payloads, templates, param patterns), not to add parallel tool stacks.
8. **Every integration provably fires.** Acceptance is telemetry + tests that
   each stage and each tool ran and handed its output to the next stage (§
   Acceptance).

## Non-goals

- Replacing Burp/Caido/Strix or the MCP arsenal table.
- A long-lived daemon or server process.
- New LLM phases. This work *reduces* LLM reliance.
- Changing the 7-Question Gate's ownership of promotion.
- A Shodan API integration (no paid key).
- Making `arsenal/tools.yaml`'s `requires_confirmation` the gate for new tools;
  the MCP `EXPOSED` allowlist stays the real gate (CLAUDE.md Safety).

## Anti-goals (failure even if it ships)

- **More noise.** Candidate volume up without confirmed/validated up = failure.
- **A deterministic layer the LLM ignores**, or leads the hunter can't act on —
  repeating the `arjun`-in-catalog-never-fired failure in a new place.
- **Silent coverage loss.** A vuln class losing its path to the hunter must fail
  CI (§ Dark-class gate), never degrade quietly.
- **Silent capability degradation.** A run that reports "no bugs" when the real
  answer is "crawl/battery never ran" is a failure; every degraded-capability
  skip must be a loud, counted run-level warning.
- **Scope/egress/ROE regression.** New traffic bypassing the scope gate, the
  egress layer, or the post-PoC audit is failure regardless of findings.
- **Account ban or target complaint** from unpaced scraping or fuzzing.

## Constraints

- **Design philosophy (CLAUDE.md):** deterministic code wherever possible; LLM
  only where judgment is unavoidable. Every new step here is deterministic.
- **Injectable deps.** `--mock` and tests stay honest: new steps take injected
  `send_fn` / fetcher / clock; no module-level network or time.
- **Three safety layers unchanged:** pre-dispatch scope gate (fail-closed), ROE
  prefix, post-PoC scope audit. All new traffic routes through them.
- **No host VPN.** The egress layer is the only IP cover; `--egress` stays
  fail-closed.
- **Package rooting.** `python3 -m amaterasu.…` from the parent dir; pytest from
  inside the repo.
- **Shared singletons** contended by concurrent runs: one Burp instance, fixed
  egress `POOL_SIZE`, Lightpanda Cloud quota, DeepSeek spend, GPU VRAM (prior
  CUDA-OOM with peer embedders).
- **Generic over target-specific** (standing rule): improvements must be
  generic; target-specific code stays quarantined.

## Slice 0 — preconditions (nothing else is measurable without these)

Verified in code 2026-10-23. Build these before any corpus work, or the funnel
changes nothing:

1. **Battery dedup key drops url/param.** `agent/battery/assemble.py:85`:
   `key = (host, normalize_vuln_class(s.vuln_class), s.template_id, s.payload, sig)`.
   Payloads for the funnel's target classes are literal — `sqli/error-quote` =
   `'`, `sqli/bool-true`, `lfi/etc-passwd`, `open-redirect/evil`,
   `cors/evil-origin`, `ssrf/metadata` (`agent/battery/payloads.py:19-41`). Feed
   thousands of `(url, param)` pairs through this and SQLi collapses to **one**
   scenario per host. Fix: key includes `(url, param, inject_at)`.
2. **Scenario budget.** `assemble(..., cap: int = 24)` (`assemble.py:43`). A real
   corpus is 10³–10⁵ pairs × 7 buckets. Needs an explicit per-host budget plus a
   ranking function that selects within it (my call: budget is per host, ranked
   by class tier × endpoint value × param-name signal, with the unbucketed tail
   sampled, never dropped wholesale).
3. **Oracle false-positive defect** (known; currently blocks `--verify` A/B)
   must be fixed first. Scaling oracle-judged scenarios from 24 to thousands
   multiplies its FP rate straight into candidate volume — the "more noise"
   anti-goal. Includes a **not-found / WAF-block guard**: archive corpora are
   mostly dead URLs whose error pages echo the param.
4. **Battery re-run is currently impossible.** `_battery_phase` skips a host
   that already has a brief (`agent/orchestrator.py` battery state check), so
   Goal 5's "refresh battery" would be a no-op. Needs a refresh path.
5. **`_battery_capped_skip` suppresses escalation** (`orchestrator.py:1030`):
   it skips the LLM hunt for a class the battery already confirmed. The battery
   confirms low-severity facts; the LLM is what turns them into impact (XSS →
   session theft/ATO, open redirect → OAuth token leak, info-disclosure →
   credential → authed surface). Change: a battery-confirmed class **raises** a
   lead's priority as an escalation lead carrying the oracle evidence, and only
   identical re-proof attempts are suppressed.
6. **Batch request primitive.** A bounded, read-only sweep tool (one request set
   → many responses) added to the MCP `EXPOSED` table, so the hunter stops
   spending 5,000 single calls. Must respect the §Rate ceiling.

## Decisions

### 1. The funnel

`recon` gains a surface-corpus stage:

1. **Shodan dork pivot** (§5) → domain candidates → existing scope gate → merged
   into host discovery.
2. **URL/request harvest** — three sources, merged and deduped into one
   first-class artifact instead of transient tool runs:
   - *passive archives* — `gau` plus a wayback pull (`wayback-url-finder` shape:
     per-domain and per-subdomain, including historical paths absent from the
     live app).
   - *active crawl* — `katana` / `linkfinder` over live pages, plus existing JS
     bundle mining (`agent/js_api_miner.py`), which previously found endpoints
     the live crawl missed, plus `agent/crawl.py` / `agent/replay.py` captures.
   - *per-page content discovery* — `ffuf` directory/file fuzzing per discovered
     path, so URLs neither archived nor linked still enter the corpus (the
     operator's "fuzzing encontrando todas as URLs por página"). Rate-limited and
     scope-gated like every other traffic source.
3. **Liveness + baseline pass** — before bucketing, probe each candidate for
   status/length and send a param-removed control request. Dead and
   error-page-echo URLs are marked, not fed blind to reflection/error oracles.
4. **Parameterized-request corpus** — the corpus primitive is a **request
   record**, not a URL string:
   `(method, url, path_params, query_params, headers, content_type, body_shape,
   auth_level, source, last_seen)`. This is deliberate: a GET-query-string-only
   corpus structurally cannot carry JSON body fields, GraphQL variables,
   headers, cookies, multipart parts, path segments or content-type confusion —
   where most remaining bugs on a mature authed app live. Battery's `inject_at`
   already supports `param|path|header|body`, so the templates are ready; only
   the corpus was at risk of being specified too narrowly. `arjun` runs on
   paramless endpoints to discover hidden params.
5. **Class bucketing** — GF-pattern logic (xss, sqli, ssrf, lfi, redirect, rce,
   idor) is a **priority ordering, never a filter**. GF patterns are greps over
   URL strings: high recall on `url=`/`redirect=`, zero signal on custom param
   names — and on a mature target the unusual param is the interesting one. Every
   unbucketed request keeps a path into the budget via a sampled tail.

`battery` consumes the corpus: each `(request, param, class)` → template →
oracle verdict through the existing scope-gated `send_fn`.

A **nuclei DAST sweep** (lostfuzzer shape: harvested URLs → nuclei fuzzing/DAST
templates, rate-limited) runs as a backstop over the same corpus. CVE-specific
nuclei flag sets, driven by the shodan/fingerprint product match, run on the
host set from step 1.

### 2. Three lead tiers; the hunter never invents URLs

Operator decision (option (a)): the strict two-tier rule is **not** adopted,
because it would have deleted baseline coverage. Today `_append_always_on`
(`agent/orchestrator.py:587`) injects one lead per always-on catalog class
(`security-misconfig`, `info-disclosure`, `cors`, `host-header` —
`agent/vuln_catalog.py:17-21`), plus tech-conditional classes from fingerprint
and KB-proposed leads, tracked as `BASELINE_COVERAGE_CASES` in `config.py`; and
strategist / pivot / memory recall push further leads at
`orchestrator.py:1936, 2091, 2696`. Under a strict rule, a GraphQL or
path-routed JSON API host — one endpoint, zero query params, which is the shape
of the baseline table's own targets — would get **zero hunts**.

Tiers:

- **Tier 1 — oracle-confirmed.** Deterministic oracle returned `strong`. Becomes
  EVIDENCE injected into the 7-Q gate (existing behavior), and under Slice 0.5 an
  escalation lead rather than a suppression.
- **Tier 2 — surface lead.** A deterministic detector fired, no oracle verdict
  (the `authz_leads.py` shape). Extended to classes with no payload oracle:
  multi-step flow detected, numeric/guessable id in body, race-shaped endpoint,
  prototype-pollution-shaped input, business-logic flow.
- **Tier 3 — prior lead.** Catalog always-on / tech-conditional / KB-proposed,
  plus strategist, pivot and memory-recall leads. Ranked behind tiers 1–2 by the
  existing breadth quota.

Plus a **per-host cold-hunt floor**: N hunts on the highest-ranked observed
endpoints even when tiers 1–2 are empty, so a clean battery never means a dark
host. (`N` default is the builder's call within the existing host budget.)

The hard rule that replaces "no free-roam" is: **every lead must be anchored to
an observed request from the corpus** — no invented paths, no guessed API
versions (`project_hunt_invented_api_versions`, `_host_seed_url` at
`orchestrator.py:579`).

Classes with no oracle template, no surface detector and no catalog prior are
**dark by construction** and must fail the dark-class gate below.

### 3. Phase-level run control — TUI spawns, no daemon

Chosen over a daemon because the architecture already supports spawning:
`runlock.py`'s docstring states the pidfile exists "so the TUI launcher can tell
whether a run is already going"; state is per-apex/per-host, atomic, resumable;
`--phases` is already validated; `events.jsonl` is already the bus the TUI
tails, so a spawned child's output appears in the cockpit for free. A daemon
would duplicate `runlock` + scope gate + egress preflight that
`orchestrator.main()` performs per invocation, and add a crash/stale/ownership
surface with no existing consumer.

One job-record format, two drains:

- **No live run for the apex** → TUI spawns an orchestrator child with the
  selected phases and host filter.
- **Live run** → TUI appends the same record to a job queue; the orchestrator
  drains it at a phase boundary, reusing the `directives.jsonl` drain point and
  extending its `_FIELDS` (`phases`, `hosts`, `mode`, `refresh`).

A **host filter flag does not exist today** and must be added to the
orchestrator CLI (no `--hosts`/`--only-host` in its argparse).

Fields:
- `mode: step` — run the named phases, then stop. `mode: continue` — run from
  the named phase through `report`.
- `refresh: auto|off` — explicit per job, so auto-refresh can never silently
  re-run recon (and with DAST default-on, re-fire a fuzzing sweep) under a
  `step` job. My call: `refresh` defaults to `off` for `step`, and follows the
  apex toggle for `continue`.

A host-filtered run writes a host-scoped report and never overwrites the apex
report (my call).

### 4. Freshness: all three mechanisms

- Persist and display `last_updated` per phase per host.
- Per-apex **auto-refresh toggle** in the TUI: when on and the surface is older
  than the threshold, the stale upstream phase re-runs before the requested one.
- **Manual refresh** always available regardless of the toggle (requires the
  Slice 0.4 battery refresh path).

### 5. Shodan: authenticated web-UI scrape, session-pinned, domain facet

No paid API key, so the flow is the web UI: dork (e.g. `product:"Grafana"`) →
facet analysis → collect domains (and IPs for reporting) → feed nuclei
validation with CVE-appropriate flags.

The operator was told, and accepted, that Shodan's terms forbid scraping and
that this uses an authenticated account, so account-ban risk is real (the prior
stripchat account ban is the precedent). Operator left the IP/egress mechanics
to me; calls, made to avoid both known failure modes:

- **Session-pinned egress, not the rotating pool.** An authed account arriving
  from churning VPNGate exits is itself a ban trigger. The scrape uses one
  stable egress identity for the life of the session.
- **Domain facet drives the pipeline; the IP facet is a report artifact only.**
  The scope gate treats non-loopback bare IPs as fail-closed
  (`project_scope_checker_bare_ip_unsupported`), so autonomously probing scraped
  IPs would require changing IP handling in the safety layer. Not worth it here:
  scraped IPs land in a run artifact for the operator to review and add to scope
  by hostname if they choose.
- Reuse the operator's logged-in session via the existing `capture_session`/CDP
  path; no new credential storage.
- Human-paced with jitter, hard page cap per dork, on-disk cache so a dork is
  never re-fetched.
- **File/paste ingest path for the same domain+IP list is built first** and is a
  first-class entry point, not just a fallback — it delivers most of the value
  at zero risk, and a blocked account then degrades the phase instead of killing
  it.
- Reuse the existing browser layer (`agent/browser_backend.py`, Lightpanda/
  Chrome CDP) — not a new scraping stack.

### 6. nuclei DAST: default on, unconditional

Operator decision, reaffirmed after the ban risk was raised a second time:
active fuzzing templates are **allowed by default on every in-scope host**, not
conditional on program policy and not gated per run like sqlmap.

Recorded risk, accepted by the operator: several programs in this workspace ban
automated scanners (Box and Braze were previously refused for exactly this), and
a ban there is a 100% coverage loss on that program.

Mitigations are still built, since they don't gate the decision (my call):
- The global rate ceiling in §Rate applies to DAST like everything else.
- An operator kill switch (`--dast off`) and a loud run-level banner naming DAST
  as active, so an operator who knows a given program's policy can turn it off
  per run.
- Scope gate, egress layer and `EXPOSED`-allowlist reasoning apply unchanged.

### 7. External corpora: vendored, curated, feeding existing machinery

Operator-named sources:

- `https://github.com/coffinxp/GFpattren` — pattern definitions for §1.5
  bucketing.
- `https://github.com/coffinxp/payloads`, `.../img-payloads` — payload corpora.
- `https://github.com/coffinxp/nuclei-templates` — extra templates.
- `https://github.com/coffinxp/lostfuzzer` — reference shape for the
  URLs→nuclei-DAST sweep, reimplemented in-pipeline.
- `https://github.com/coffinxp/wayback-url-finder` — reference shape for the
  archive-pull harvest source (§1.2); the harvest must include historical paths.
- `https://github.com/coffinxp/loxs` — reference for per-class scanner bundling
  (LFI / open-redirect / SQLi / XSS over a URL list); informs which
  oracle/template pairs each bucket needs. Not shelled out to.
- `https://github.com/sofibox/virustotal` — enrichment only (reputation /
  passive DNS on discovered domains and IPs), never a traffic source. First
  thing cut under sequencing pressure.

These land in `dependencies/audit-sources/` (gitignored, regenerable, per repo
convention) and are indexed into the RAG layer / battery template library /
`payload_forge` inputs. They do **not** become autonomous tools. Downloaded
third-party corpora are untrusted data: each goes in its own directory, is
parsed by code living elsewhere, and is never executed.

**Curation gate (my call, required):** every vendored payload passes
`agent/payload_gate.py` before entering any autonomous path. The coffinxp sets
contain destructive and high-volume payloads; without the gate a file in a
vendored repo can push a write/DoS payload into an autonomous path — the exact
ROE line CLAUDE.md's Safety section draws.

### 8. Parallelism: per-resource leases

- **Inside one apex:** fan out hosts and independent phases beyond today's
  `HUNT_WAVE_WIDTH=4` / `--fingerprint-workers 8`.
- **Across apexes:** several apexes concurrently from the TUI, each with its own
  `runlock`.
- **Per-resource leases, not a global phase token** (my call, replacing the
  earlier "2 apexes, 1 traffic phase" default): a single global token would
  serialize nearly the whole pipeline — `recon`, `fingerprint`, `battery`,
  `hunt`, `auth_hunt`, `strix_exploit` and `validate` all send traffic — buying
  almost nothing over raising `HUNT_WAVE_WIDTH`. Instead lease each real scarce
  resource: the single Burp instance, N egress pool slots, Lightpanda quota
  units, a DeepSeek spend ceiling, GPU/embedder slots.
- Contention on these has a known *silent* failure mode — `McpBusy` stalls,
  Lightpanda quota fallback, CUDA OOM with peer embedders, and several
  fail-open paths that skip crawl/battery on timeout. Therefore: **any
  degraded-capability skip is a loud run-level warning, counted in the run
  summary**, never a log line.

### 9. Rate ceiling

One cross-cutting pacer is required by the ban anti-goal, because there is none
today: `send_fn`, `arsenal/runner.py` and nuclei's own `-rl` pace
independently, while the funnel + DAST + `arjun` + `ffuf` multiply request
volume by orders of magnitude. The pacer sits under `send_fn`, under the arsenal
runner, and is reflected into nuclei/ffuf args, with a per-host and per-apex
budget.

## Acceptance — telemetry + integration tests (operator decision)

Acceptance is **not** an impact-rate number. The operator's criterion: telemetry
shows the whole workflow runs end to end and each tool integrates correctly, with
tests. Live impact rate is explicitly not the gate (prior experience: live
impact rate swings on variance, `project_impact_rate_regression_2026_10_17`, and
a whole "measured" number once turned out to be a DeepSeek 402 artifact,
`project_juiceshop_402_invalid_run`).

Concretely:

1. **Per-stage counters** in `events.jsonl`: domains from shodan ingest, URLs per
   harvest source (archive / crawl / js-miner / ffuf), live vs dead after the
   liveness pass, requests in corpus, params discovered by `arjun`, requests per
   class bucket (incl. unbucketed tail), scenarios assembled vs budget, oracle
   verdicts by strength, surface leads by class, leads by tier handed to hunt,
   hunt verdicts by outcome, DAST findings, candidates, confirmed, validated.
2. **A per-tool "did it fire and did its output reach the next stage" assertion**
   — the direct fix for the `arjun`-catalogued-never-fired class of failure. Each
   integration has a test proving: invoked, produced parseable output, and that
   output appears in the downstream artifact.
3. **`--mock` end-to-end** coverage of every new stage, and fixtures for the
   Shodan scraper (no live Shodan in tests).
4. **Dark-class gate:** a CI test enumerating `agent/vuln_catalog.CATALOG` ×
   {oracle template, surface detector, catalog prior} that **fails** when a class
   maps to none. Mechanical, not narrative — otherwise "dark classes are
   reported" degrades into "someone listed the classes they remembered", and the
   silent-coverage-loss anti-goal is violated by construction.
5. **Degradation visibility:** a run summary listing every fail-open skip
   (crawl timeout, battery skip, quota fallback, MCP busy) so "no bugs found" is
   never confused with "the stage never ran".
6. Existing `cost_report.py` stays the cost view; no new cost system.

Optional and not the gate: a fixed-sha Juice Shop Tier B arm may be run for
information once the funnel lands.

## What is left to the builder

- Module boundaries and file layout for the new recon stages (harvest artifact,
  liveness pass, request corpus, bucketing, shodan ingest + scrape, DAST sweep)
  within `agent/`.
- The corpus on-disk schema and its location under `targets/<apex>/`.
- How surface detectors for currently-dark classes are expressed — extending
  `agent/battery/authz_leads.py`, a sibling module, or a declarative detector set.
- Whether GF patterns are translated into a repo-native format at vendor time or
  read from the vendored corpus at runtime.
- The scenario ranking function and the per-host budget value.
- The cold-hunt floor `N` within the existing host budget.
- Job-queue record schema (extending `agent/directives.py` `_FIELDS`) and the
  exact phase-boundary drain point.
- Staleness threshold defaults and where the per-apex auto-refresh toggle lives.
- TUI surface for all of it (job launcher, per-host phase picker, step/continue,
  freshness display, multi-apex monitoring) — see `agent/tui/README.md`; today
  `controls.py` is minimal and the TUI is read-mostly attach.
- Lease mechanism (lock file vs semaphore dir) and its behaviour when a holder
  dies.
- Pacer implementation and default rates.
- Slice order in the plan. Slice 0 comes first; the rest is the builder's
  sequencing call.
