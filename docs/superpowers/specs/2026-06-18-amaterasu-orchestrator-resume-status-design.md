# Orchestrator resume-safety, end-of-run status, and intel-bloat fix

## Problem

Three related issues surfaced while resuming a wide-scope run (snapchat.com,
3259 subdomains, 31 core hosts fingerprinted/triaged/hunted, 0 confirmed):

1. **Resume-safety bug.** In the hunt loop (`orchestrator.py:216-221`),
   `sd.mark_tested(key)` runs *before* `run_agent("hunt", ...)`:
   ```python
   sd.mark_tested(key)
   hres = run_agent("hunt", ...)
   ```
   If the process crashes or the VPN drops mid-`run_agent` (the longest,
   most failure-prone phase, alongside fingerprint's network calls), the
   item is already recorded as tested even though no hunt actually
   completed. On resume, `sd.is_tested(key)` skips it forever — the host
   silently loses coverage with no signal that anything went wrong.

2. **No structured "what's next" signal.** After core hosts finish
   triage+hunt, there are two legitimate next moves — triage the deferred
   `tier=internal` hosts (3228 of them here), or dig deeper into the
   already-triaged core hosts (e.g. a `suspected` class that lost out to
   `SPECIALIZED_PER_HOST`'s cap and was never hunted). Today nothing surfaces
   this choice; a human has to manually diff `state.json` across hosts (as
   done by hand for this run) to find it. The decision should stay
   human-in-the-loop (per-run, not automatic) but needs the orchestrator to
   hand over the facts.

3. **Intel-prompt bloat.** `apex.state["intel"]` is a single list that grows
   for the entire run (every hunt's `analyst_mod.analyze()` call appends to
   it). Both `_hunt_body` and `_senior_body` are passed the *entire*
   accumulated list, not just the hits from the current query:
   ```python
   for intel in analyst_mod.analyze(f"{item.get('vuln_class','')} {tech}".strip(),
                                     query_fn=query_fn):
       apex.add_intel(intel)
   ...
   hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), ...)
   ```
   By host 31 of this run the list already held 64 entries, almost all
   irrelevant to any single host/vuln_class, and every subsequent hunt or
   senior-consult prompt embedded all of them. This is unbounded growth:
   token cost per hunt call rises with how far into the run you are,
   independent of that call's actual relevance.

## Design

### 1. Fix resume-safety: mark tested only after success

Move `mark_tested` to after `run_agent` returns, both in the main hunt loop
and in `_run_consult`'s continued-hunt call:

```python
hres = run_agent("hunt", _hunt_body(item, fresh_intel), in_scope,
                 provider=provider,
                 model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                 vuln_class=item.get("vuln_class"))
sd.mark_tested(key)
```

If `run_agent` raises or the process dies before returning, the key is never
written, so a resumed run re-attempts that exact item. This may occasionally
re-send a hunt that actually completed server-side just before a crash
(acceptable — re-testing is idempotent from the target's perspective) in
exchange for never silently losing coverage.

No new state fields. `tested[]` per host remains the resume cursor — it
already has host-level + item-level granularity, so a separate "current
host" cursor (considered and rejected, see brainstorm) would be redundant.

### 2. `compute_status(apex)` — structured end-of-run signal

New pure function (`orchestrator.py`, colocated — no new module needed for
this size) that inspects `apex.state` after a run and reports what's
incomplete, without making any decision itself:

```python
def compute_status(apex: Apex) -> dict:
    subs = apex.state["subdomains"]
    core_hosts = {s["host"] for s in subs if s.get("tier", "core") == "core"}
    fingerprinted_core = [h for h in core_hosts
                           if apex.subdomain(h).state.get("fingerprint")]
    core_done = bool(core_hosts) and len(fingerprinted_core) == len(core_hosts)

    cap_gaps = []
    for h in fingerprinted_core:
        sd = apex.subdomain(h).state
        susp = sorted(sd.get("suspected", []),
                       key=lambda s: s.get("confidence", 0), reverse=True)
        tested = sd.get("tested", [])
        missed = [s for s in susp[SPECIALIZED_PER_HOST:]
                  if not any(s["vuln_class"] in t for t in tested)]
        if missed:
            cap_gaps.append({"host": h, "missed": missed})

    internal_pending = sum(
        1 for s in subs if s.get("tier") == "internal"
        and not apex.subdomain(s["host"]).state.get("fingerprint"))

    unvalidated = sum(len(apex.subdomain(h).state.get("candidates", []))
                       for h in core_hosts) - len(apex.state.get("confirmed", []))

    return {
        "core_done": core_done,
        "core_hosts": len(core_hosts),
        "cap_gaps": cap_gaps,
        "internal_pending": internal_pending,
        "unvalidated_candidates": max(unvalidated, 0),
    }
```

At the end of `main()`, after the report is written, print one line with a
fixed, greppable prefix:

```python
status = compute_status(apex)
print(f"STATUS: {json.dumps(status)}")
```

This is the only CLI-visible change. No new flag, no new subcommand — the
autonomous CLI path (no human in the loop) ignores the line same as any
other `print()`.

### 3. Interactive consumption of `STATUS:`

This is a contract for the interactive (Claude Code plugin) side, not a
code change in `orchestrator.py` beyond the print above. After invoking the
orchestrator, the interactive flow:

1. Parses the `STATUS: {...}` line from stdout.
2. If `cap_gaps` is non-empty → surface it and ask whether to close the gap
   now (a targeted re-run hunting just those missed classes, not a global
   cap bump).
3. Else if `core_done` and `internal_pending > 0` → ask whether to triage
   the internal tier (`--tier internal`) or stop here.
4. If `unvalidated_candidates > 0` → flag this before anything else; it
   means candidates exist that never got a validate pass (e.g. `validate`
   was excluded from `--phases` on a prior run).

This logic lives in the interactive skill/command that drives the
orchestrator, not in `orchestrator.py` itself — keeping the autonomous CLI
path decision-free, per the explicit scope decision (interactive-only).

### 4. Stop embedding full accumulated intel in prompts

Change the hunt-loop and consult call sites to pass only the current
query's hits, not `apex.state["intel"]`:

```python
fresh_intel = analyst_mod.analyze(
    f"{item.get('vuln_class','')} {tech}".strip(), query_fn=query_fn)
for intel in fresh_intel:
    apex.add_intel(intel)          # still recorded, for report/audit
apex.set_phase("hunt")
hunts += 1
hres = run_agent("hunt", _hunt_body(item, fresh_intel), in_scope,
                 provider=provider,
                 model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                 vuln_class=item.get("vuln_class"))
sd.mark_tested(key)
```

Same substitution in `_run_consult`'s call to `_senior_body` — pass the
`fresh_intel` captured for that hunt item instead of `apex.state["intel"]`.

`apex.state["intel"]` keeps accumulating for the full run (it's useful for
the final report / audit trail), it just stops being the thing injected
into every prompt. Per-call token cost becomes O(k) (the RAG `k` hits for
this query) instead of O(n) (total intel gathered so far in the run).

## Implementation sketch — call sites touched

- `orchestrator.py` hunt loop (~lines 199-235): reorder `mark_tested`,
  swap `apex.state["intel"]` → `fresh_intel` in `_hunt_body` call.
- `orchestrator.py` `_run_consult` (~lines 69-86): swap
  `apex.state["intel"]` → the `intel` passed into it (already scoped to the
  call site — caller must thread `fresh_intel` through instead of
  `apex.state["intel"]`).
- `orchestrator.py` `main()` (end, after report write): add
  `compute_status` call + `STATUS:` print.
- New function `compute_status` near the other module-level helpers
  (`_pending_internal_notice` is the closest precedent — same shape, lives
  beside it).

## Testing

- `test_orchestrator.py` (or wherever the hunt-loop tests live): simulate a
  `run_agent` that raises partway through; assert the item is **not** in
  `tested[]` after the run, and a second `run()` call re-attempts it.
- Unit test for `compute_status`: build a fake apex with (a) all core
  fingerprinted + no gaps + no internal pending → `core_done=True`,
  `cap_gaps=[]`, `internal_pending=0`; (b) one host with 4 suspected classes
  and only top-3 tested → that host appears in `cap_gaps`; (c) some
  `tier=internal` hosts unfingerprinted → `internal_pending` counts them.
- Unit test asserting `_hunt_body`'s intel argument length matches the
  current query's hit count (`k`, default 5), not the cumulative
  `apex.state["intel"]` length, after several hunt iterations in a fake
  multi-host run.

## Out of scope

- No new CLI flag for the autonomous path — status stays informational
  there.
- No cache/index of intel by `(vuln_class, tech)` — RAG queries are
  deterministic and free of LLM cost, so caching them saves CPU, not
  tokens; not worth the added state (considered and rejected, see
  brainstorm: Approach B).
- No explicit `cursor` field tracking "current hunting host" — per-host
  `tested[]` already serves as the resume cursor at finer granularity
  (considered and rejected: Approach C).
- Does not change `SPECIALIZED_PER_HOST`, `TRIAGE_SONNET_CAP`, or any other
  existing cap/budget constant — `cap_gaps` only *reports* what those caps
  excluded, closing a gap is a targeted re-run decision made interactively,
  not a default-behavior change.
