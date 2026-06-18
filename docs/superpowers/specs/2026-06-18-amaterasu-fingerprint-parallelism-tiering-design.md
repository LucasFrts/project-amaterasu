# amaterasu — Fingerprint Parallelism + Core/Internal Tiering (design)

**Date:** 2026-06-18
**Status:** approved design, pending implementation plan
**Scope:** parallelize the fingerprint phase (up to N concurrent hosts) and split scope
hosts into `core` (explicit, bounty-relevant assets) vs `internal` (wildcard-zone corp
infra) tiers, defaulting the pipeline to `core` only and cascading that filter through
triage/rank/hunt without extra flags.

## Problem

First Snapchat re-run exposed a pacing problem: fingerprint processes hosts strictly
sequentially (`for sub in apex.state["subdomains"]`), ~3 min/host. The Snapchat scope
resolves to 396 hosts — ~32 explicit core assets (`*.snapchat.com`, bitmoji, playcanvas)
plus ~360 hosts enumerated from wildcard zones (`*.sc-core.net`, `*.sc-corp.net`, internal
corp infra). At sequential pace, a full sweep is a ~20h run before hunt even starts, and
most of that time is spent on low-value internal infra rather than the bounty-eligible
core surface.

`agent/recon.py`'s `discover()` already produces hosts in the right priority order
internally (`explicit` hosts first, then `enum_apexes` wildcard results) — that ordering
is just never persisted or used to gate work downstream.

## Architecture

```
recon ─► fingerprint (parallel, tier-filtered) ─► triage (skips empty fingerprint) ─► rank ─► hunt ─► validate ─► report
```

No new phase. Two orthogonal changes inside the existing `fingerprint` phase, plus one
guard added to `triage`:

1. **Tiering** — every subdomain gets a persisted `tier: "core" | "internal"` field, set
   at recon time. `fingerprint` defaults to processing `tier == "core"` only
   (`--tier {core,internal,all}`, default `core`).
2. **Parallelism** — fingerprint runs hosts concurrently via `ThreadPoolExecutor`
   (`--fingerprint-workers N`, default 8).
3. **Cascade without new flags** — `triage` skips any host whose fingerprint is empty
   (no tech detected — nothing happened to fingerprint it yet). Since `rank`/`hunt`
   only act on triage's `suspected` output, internal hosts fall out of the rest of the
   pipeline automatically when `--tier core` (the default) was used.

This is a behavior change to the default pipeline: a plain run today processes every
in-scope host; after this change, a plain run processes only the core tier, and prints a
clear next step for the rest.

## Components

### 1. Tier tagging — `agent/recon.py`

`discover()` currently returns `list[str]`. Change to return `list[tuple[str, str]]`
(`(host, tier)`). Tier rule (note: `_enum_plan` always seeds `apexes = {apex_host}`, so
the primary target's own subdomains must stay `"core"` — only *other* wildcard zones,
e.g. `*.sc-core.net`, are internal infra):

- hosts from `explicit` (literal scope-file lines) → `"core"`
- hosts from enumerating `enum_apexes == apex_host` → `"core"` (it's the target itself)
- hosts from enumerating any other `enum_apexes` entry → `"internal"`

The `add()` closure already distinguishes the two call sites (loop 1 vs loop 2) — just
thread the tier value through, comparing `ap == apex_host` in loop 2.

`Apex.add_subdomain()` gains a `tier: str` parameter and persists it in the subdomain
dict: `{"host": ..., "live": ..., "tech": ..., "status": ..., "tier": ...}`.

`orchestrator.run()`'s recon block updates accordingly:
```python
for host, tier in hosts:
    apex.add_subdomain(host, live=True, tech=[], tier=tier)
```

### 2. Thread-safe blackboard writes — `agent/blackboard.py`

`Apex.save()` writes the single shared `state.json` — multiple fingerprint workers will
call it concurrently (each after mutating its own subdomain dict in `state["subdomains"]`,
a different dict per host, so no value-level race). The file write itself needs
serializing to avoid two threads' `write_text`+`replace` interleaving on the same tmp
path. Add an instance lock:

```python
import threading

class Apex:
    def __init__(self, target_dir: Path):
        self._lock = threading.Lock()
        ...

    def save(self) -> None:
        with self._lock:
            _save_atomic(self.path, self.state)
```

`Subdomain.save()` is untouched — each host's file is unique, no cross-thread writer
collision is possible there.

### 3. Parallel, tier-filtered, skip-if-done fingerprint — `agent/orchestrator.py`

Replace the sequential fingerprint loop:

```python
if "fingerprint" in phases:
    apex.set_phase("fingerprint")
    wanted_tiers = {"core"} if args_tier == "core" else \
                   {"internal"} if args_tier == "internal" else {"core", "internal"}
    targets = [s["host"] for s in apex.state["subdomains"]
               if s.get("tier", "core") in wanted_tiers
               and not apex.subdomain(s["host"]).state.get("fingerprint")]

    def _job(host: str):
        return host, fingerprint_mod.collect(host, runner_fn=runner_fn, in_scope_fn=gate.allows)

    with ThreadPoolExecutor(max_workers=fingerprint_workers) as ex:
        for host, fp in ex.map(_job, targets):
            sd = apex.subdomain(host)
            sd.set_fingerprint(fp)
            tech = fingerprint_mod.flat_tech(fp)
            next(s for s in apex.state["subdomains"] if s["host"] == host)["tech"] = tech
            apex.save()
            print(f"fingerprint {host}: tech={tech} cve={fp['server']['cve']} "
                  f"js={len(fp['js']['endpoints'])}")
```

- "skip-if-done" (`not ...state.get("fingerprint")`) makes a re-run with `--tier internal`
  cheap: core hosts already fingerprinted are never re-touched, regardless of `--tier`
  value, since the filter is tier-membership AND not-yet-fingerprinted.
- `ex.map` preserves no particular completion order in output but each result is written
  independently as it completes — fine, since `print` ordering doesn't matter and `save()`
  is called after every single host (resumable mid-sweep, same as today).
- `fingerprint_workers` and `args_tier` come from new CLI flags (below), threaded into
  `run()` as keyword args with the same "default if unset" pattern as `model`.

### 4. Triage skip-empty guard — `agent/orchestrator.py`

```python
if "triage" in phases:
    apex.set_phase("triage")
    for sub in apex.state["subdomains"]:
        sd = apex.subdomain(sub["host"])
        if not sd.state.get("fingerprint"):
            continue   # no signal yet (internal-tier host not fingerprinted this run)
        suspected = triage_mod.run_triage(...)
        ...
```

This single guard is what makes tiering "pipeline-wide" without a `--tier` flag on every
phase: rank only sees triage's `suspected` entries, hunt only dispatches on ranked
entries — both naturally exclude untouched internal hosts.

### 5. CLI flags — `agent/orchestrator.py:main()`

```python
p.add_argument("--tier", default="core", choices=["core", "internal", "all"],
               help="which scope tier fingerprint should process this run "
                    "(default: core — explicit bounty-eligible assets). "
                    "Internal infra (wildcard-zone hosts) is skipped by default; "
                    "re-run with --tier internal (or all) to map the rest.")
p.add_argument("--fingerprint-workers", type=int, default=8,
               help="max concurrent hosts during the fingerprint phase (default: 8)")
```

### 6. End-of-run pending-tier notice — `agent/orchestrator.py:main()`

After `run()` returns, compute and print (only if non-zero):

```python
pending_internal = sum(1 for s in apex.state["subdomains"]
                       if s.get("tier") == "internal"
                       and not apex.subdomain(s["host"]).state.get("fingerprint"))
if pending_internal:
    print(f"{pending_internal} internal-tier hosts not yet mapped. "
          f"Re-run with --tier internal (or --tier all) to finish the sweep.")
```

## Out of scope (explicitly deferred)

- Parallelizing `hunt` (LLM agent dispatch) — separate concern, has its own budget/consult
  logic; not requested here and riskier to parallelize without review.
- A third tier or finer-grained zone selection (e.g. per-wildcard-zone flags) — two tiers
  match the actual scope shape (explicit vs enumerated) and the user's stated need.
- Persisting a computed `fingerprint_progress` summary field — the pending-tier notice is
  computed on demand from existing data; no new aggregate state needed.

## Testing

- `agent/recon.py`: `discover()` returns correct `(host, tier)` pairs for explicit vs
  wildcard-derived hosts (extend existing recon tests).
- `agent/blackboard.py`: concurrent `Apex.save()` calls from multiple threads don't
  corrupt `state.json` (spin N threads mutating distinct subdomains, assert final JSON
  parses and contains all N updates).
- `agent/orchestrator.py`: fingerprint phase with `--tier core` only touches core-tagged
  hosts; `--tier internal` only touches internal-tagged hosts and skips already-fingerprinted
  ones; `--tier all` touches both seen-as-pending hosts in one run.
- Triage phase skips hosts with empty fingerprint (mock fingerprint dict for one host as
  `{}`, assert `run_triage` is never called for it).
- End-of-run notice fires only when pending internal hosts exist, with the right count.
