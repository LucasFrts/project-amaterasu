# S0 — Host Budget Allocation & Reachability — Design

Date: 2026-09-07
Status: approved-for-planning
Sub-project: 1 of 4 in the business-logic hunting program (S0 → S1 → S2 → S3)
Builds on: `agent/orchestrator.py` (hunt phase machine), `agent/config.py`
(`compute_hunt_budget`), `agent/replay.py` (`build_send_fn`), `agent/crawl.py`
(`_anon_nav_seed`), `agent/telemetry.py`, `agent/cost_report.py`.

## Program context

The user's goal is business-logic hunting: navigate real flows, exercise features,
and validate logical flaws — not only clear-cut vulnerability classes. That program
is decomposed into four sub-projects:

| | Deliverable |
|---|---|
| **S0** (this spec) | Host budget allocation + reachability. Hunt budget reaches the product hosts at all. |
| **S1** | browser-use layer: our Chrome (egress proxy, WebRTC off) + browser-use as the hands + ordered CDP capture → `flow.json`; operator takeover; per-flow step/cost caps; detailed per-flow-type instructions. |
| **S2** | `auth_hunt` evolved (js_api_miner/matrix surface, caps, feature exercise) + new `logic_hunt` phase (deterministic mutation catalog over a recorded flow, driven through `replay.py`). |
| **S3** | Business-logic report: 5 pillars (executive impact summary → intended flow → broken assumption → step-by-step PoC → CWE-840/OWASP comparative table) + a validation gate for the logic class. |

S0 comes first because the later sub-projects have no effect without it: improving
`auth_hunt` is pointless while the product hosts never receive hunt budget.

## Problem

The 2026-09-02 privy.io run (`targets/privy.io/events.jsonl`, 1097 events) spent
87% of its hunt budget on the marketing site and never tested the product.

| host | surface items | `hunt` events | candidates |
|---|---|---|---|
| home.privy.io (marketing) | 161 | **755** | 1 |
| dashboard.privy.io (the product) | 188 | **3** | 0 |
| auth.privy.io (the product) | 311 | **0** | 0 |
| api.privy.io | 132 | 0 (4 auth_hunt) | 0 |
| recovery.privy.io | 132 | 0 | 0 |

Timeline: hunt began on home at 02:23 and stayed there until 03:52 — 90 minutes —
emitting `unreachable_streak consecutive=6`, meaning most of that time went into
requests against a host the hunter could not even reach. At 04:09 the anon-nav crawl
finally ran on the other hosts and harvested 105/134/134/134 leads; the phase moved
to `auth_hunt` at 04:10:13 and to `report` at 04:10:48. All of that freshly
discovered surface was discarded 35 seconds after being found.

## Root causes (four, all fixable in deterministic code)

**D1 — Sequential drain, no per-host quota.** The budget loop
`while hunts < max_hunts` (`orchestrator.py:1707`) sits *inside* the per-host loop
and shares one global counter. The first host may legally consume 100% of the
budget. No per-host share exists.

**D2 — Host ordering ignores surface size.** `_host_score`
(`orchestrator.py:1389`) is `_host_signal_score(fingerprint)` (`:2016`) — the max
confidence among deterministic triage signals, nothing else. Surface volume,
sensitive-endpoint count and product-ness are not considered, so home (11 products,
marketing) outranked auth (311 surface items).

**D3 — `unreachable_streak` is telemetry only, by explicit design.** The comment at
`orchestrator.py:1850-1864` states it is "REPORTED, not acted on", because aborting
a host on absent telemetry would abandon a rich worklist mid-coverage, and names the
correct fix: "it needs a reachability probe per lead, not an inference from absent
telemetry." That probe was never built, so 90 minutes burned.

**D4 — Surface discovery happens after allocation.** `_anon_nav_seed`
(`orchestrator.py:1403`) is called inside the per-host hunt loop, so a host ordered
later only discovers its surface once the budget is already spent.

## Non-goals

- No LLM anywhere in this spec. Allocation, ordering, probing and reclaim are all
  deterministic code (repo design philosophy).
- No change to what a hunt *does* — only to which host gets to run one.
- No change to `compute_hunt_budget`'s total. S0 divides the existing total; it does
  not grow it.
- Not fixed here (real defects seen in the same run, recorded as follow-ups):
  `impact_validation skipped:"no_transport"`, and the repeated
  `provider_hybrid reason:"exception"` ollama→deepseek fallbacks.

## Architecture

```
fingerprint
    │
    ├──▶ anon_nav pre-pass over ALL hosts        (D4: surface known before allocation)
    │       fail-open per host, CRAWL_TIMEOUT_S
    ▼
host_value(state) per host                       (D2: surface + sensitivity + signal)
    ▼
allocate(hosts, total, min_per_host, max_share)  (D1: floor >=1, ceiling 40%)
    ▼
per-host hunt loop
    ├─ reachability probe (build_send_fn)        (D3: evidence, not inference)
    │    fail x2 -> host_abandoned + reclaim
    ├─ while host_hunts < alloc[host] and hunts < max_hunts:  ...existing wave loop...
    └─ on host end: reclaim(unused) -> redistributed to remaining hosts by value
```

## Components

### `agent/host_budget.py` (NEW) — pure, no I/O, offline-testable

```python
def host_value(state: dict) -> float:
    """Deterministic host worth. No LLM, no network. Terms:
       - surface volume, log-scaled (311 items is not worth 3x 104)
       - count of sensitive endpoints (reuses js_api_miner.is_sensitive)
       - product markers (login form, api host, authed routes in the surface)
       - triage signal confidence (today's _host_signal_score, now one term of several)
       Missing/empty fingerprint -> 0.0, never raises."""

def allocate(hosts: list[str], total: int, *, min_per_host: int = 1,
             max_share: float = 0.4, value_fn) -> dict[str, int]:
    """Proportional-to-value quotas with a floor and a ceiling. The ceiling is the
    D1 fix: no host may take more than max_share of the pool, so auth/dashboard/api
    receive budget even when the ranking heuristic is wrong — it is a defense
    against the heuristic itself, which better ordering alone cannot provide
    (better ordering only changes *which* host monopolizes). A host's proportional
    share can exceed the room its own ceiling leaves — that excess is not dropped:
    a second deterministic pass offers it on to hosts still under their own
    ceiling, in the same value order, until the leftover is placed or every host
    sits at its ceiling. Only a value distribution skewed enough that every host
    is already at its ceiling can strand any of `total`."""

def reclaim(alloc: dict[str, int], host: str, unused: int, *,
            remaining: list[str], value_fn) -> dict[str, int]:
    """A host that finished or was abandoned with quota left returns it to the pool,
    redistributed across `remaining` by value. Budget is never lost."""
```

`_host_score` in the orchestrator becomes a call to `host_value` — the same function
orders hosts and sizes their quotas, one source of truth.

### `agent/orchestrator.py` — wiring

- Per-host inner loop becomes `while host_hunts < alloc[host] and hunts < max_hunts`.
- On host completion or abandonment: `reclaim` with the unspent quota.
- `_anon_nav_seed` moves out of the per-host loop into a pre-pass over all hosts,
  before `host_value`/`allocate`. Fail-open per host (a crawl that raises never sinks
  the pass), bounded by the existing `CRAWL_TIMEOUT_S`.
- Reachability probe before the host's first lead (below).
- `unreachable_streak` keeps its current telemetry-only behavior, plus a priority
  demotion for the host. The hard cut belongs to the probe alone — this preserves the
  existing principle of never aborting a host on absent telemetry.

### Reachability probe (the D3 fix the existing comment asks for)

Before spending a host's first lead, probe the host root through
`replay_mod.build_send_fn()` — the same transport `replay` uses, already carrying the
fail-closed egress leak guard. The result is **evidence**, not inference:

- Any HTTP response, including 401/403 → host is reachable, proceed.
- Transport failure (timeout / refused / egress error) → retry once
  (`REACHABILITY_PROBE_RETRIES`); a second failure emits
  `host_abandoned{reason:"unreachable", probe_status}` and reclaims the quota.

On the privy run this probe would have failed immediately on home and freed ~90
minutes of budget for the product hosts.

### Telemetry (`events.jsonl`, read by `cost_report.py` and the dashboard)

- `budget_alloc` — `{host, value, share, reason}`, once per host; the allocation is
  auditable after the fact.
- `budget_reclaim` — `{from_host, amount, redistributed_to}`.
- `host_abandoned` — `{host, reason, probe_status, unused_budget}`.

## Config (`agent/config.py`)

| key | value | why |
|---|---|---|
| `HOST_BUDGET_MAX_SHARE` | `0.4` | per-host ceiling; no host drains the pool |
| `HOST_BUDGET_MIN_PER_HOST` | `1` | floor — every in-scope host gets >=1 hunt |
| `HOST_VALUE_SURFACE_WEIGHT` | tunable | `host_value` term weight |
| `HOST_VALUE_SENSITIVE_WEIGHT` | tunable | `host_value` term weight |
| `HOST_VALUE_SIGNAL_WEIGHT` | tunable | `host_value` term weight |
| `REACHABILITY_PROBE_TIMEOUT` | `10` (s) | cheap probe |
| `REACHABILITY_PROBE_RETRIES` | `1` | never abandon a host on one network hiccup |
| `UNREACHABLE_SURFACE_CAP` | `6` (unchanged) | now a demotion signal only; the cut is the probe |

## Safety

The three deterministic safety layers are untouched: pre-dispatch scope gate, ROE
prefix, post-PoC scope audit. The reachability probe goes through
`build_send_fn`, so it inherits the fail-closed egress leak guard and sends no
attack traffic — it is a single request to the host root. Allocation changes which
in-scope host is worked, never whether a host is in scope.

## Testing (TDD, offline, no network)

- `host_value`: monotonic in surface size; a sensitive endpoint outweighs raw
  volume; a host with no fingerprint returns 0.0 without raising.
- `allocate`: sum <= total; no host above `max_share`; every host >= `min_per_host`
  when `total >= len(hosts)`; degrades without raising when `total < len(hosts)`;
  deterministic (same input, same output).
- `reclaim`: unused returns to the pool and is redistributed by value; total budget
  is conserved (invariant test).
- Reachability probe: `send_fn` injected; success proceeds; two failures abandon and
  reclaim; 401/403 counts as **reachable**.
- Pre-pass: a crawl raising on one host does not sink the pass (fail-open).
- **privy regression**: a fixture carrying the run's real numbers (home 161 surface /
  104 endpoints, auth 311/180, dashboard 188/41, api 132, recovery 132) asserts that
  dashboard and auth receive quota > 0 and that home stays <= 40%. The fixture is a
  table of numbers — generic, no target-specific logic in the pipeline.

All live seams (`send_fn`, crawl) are injected, so `--mock` and the test suite stay
honest.

## Slicing (the plan finalizes)

1. `host_budget.py` pure (`host_value` / `allocate` / `reclaim`) — TDD, no integration.
2. Orchestrator wiring: `_host_score` → `host_value`, per-host quota in the inner
   loop, `reclaim` at host end.
3. Reachability probe + abandonment + reclaim.
4. anon_nav pre-pass moved ahead of allocation.
5. Telemetry (`budget_alloc` / `budget_reclaim` / `host_abandoned`) + `cost_report.py`
   readout.

## Follow-ups (non-blocking, from the same privy evidence)

- `impact_validation` skipped with `no_transport` — the validation phase received no
  send transport. Belongs with S2 (impact validation feeds logic verdicts).
- `provider_hybrid reason:"exception"` fired dozens of times (ollama failing over to
  deepseek). Provider-layer defect, separate from budget.
- Once S1 lands, `host_value` should also weigh recorded flows: a host carrying a
  recorded business-logic flow is worth more than its raw surface count implies.
