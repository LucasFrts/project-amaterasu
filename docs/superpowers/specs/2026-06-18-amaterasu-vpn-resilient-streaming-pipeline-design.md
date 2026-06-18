# VPN-resilient streaming pipeline (fingerprint → triage → hunt/validate)

## Problem

Two related pains on long runs against wide-scope programs:

1. **Silent VPN failure.** `fingerprint` runs all targets through one
   `ThreadPoolExecutor(max_workers=fingerprint_workers)` (`orchestrator.py:184-197`).
   `_job()` already catches exceptions and returns a sentinel, but there is no
   timeout on the underlying `runner_fn` call, and a failed host is
   indistinguishable from a host that was correctly tier-filtered out. When the
   bug-bounty VPN drops mid-run, hosts silently end up unfingerprinted and the
   run *looks* complete — nothing in `state.json` or the final STATUS line
   flags that anything went wrong, so an agent reading the output (or the
   operator) reads it as full success.
2. **Three hard phase barriers.** `fingerprint` (all hosts) → `triage` (all
   hosts) → the `hunt`/`validate` for-loop only start once every host upstream
   is fully done (`orchestrator.py:164-329`). A host that finishes fingerprint
   early sits idle until the slowest host in the batch finishes, which both
   wastes wall-clock time and means a VPN drop late in fingerprint costs the
   whole phase's progress toward hunting, not just the unfinished hosts.

Separately, two telemetry gaps make both problems harder to diagnose:

3. **Per-host phase never updates.** `Subdomain.state["phase"]` is set to
   `"init"` at construction (`blackboard.py:28`) and never written again.
   `dashboard/backend/reader.py:65` reads exactly that field per host, so the
   dashboard shows every host stuck at `"init"` regardless of real progress —
   only the apex-level `state["phase"]` (`Apex.set_phase`, global, not
   per-host) actually advances.
4. **No record of what an agent was told / what it answered**, per host per
   phase — when the pipeline misbehaves there's no way to see the actual
   prompt/response that produced a given decision.

## Design

### 1. Fingerprint: batched producer, VPN healthcheck, timeout+retry

Replace the single `ex.map()` over all targets with explicit batches of 4:

```python
FINGERPRINT_BATCH_SIZE = 4
FINGERPRINT_JOB_TIMEOUT = 60       # seconds, per host
VPN_CHECK_POLL_INTERVAL = 15       # seconds, while VPN is down
```

- `_job(host)` wraps the existing `fingerprint_mod.collect(...)` call with a
  hard timeout (`FINGERPRINT_JOB_TIMEOUT`). On timeout: **1 automatic retry**.
  If the retry also times out / raises: mark `fingerprint_failed=True` on that
  host's `state.json` (new field) instead of just printing and moving on.
  This makes the failure a durable, queryable state instead of a vanishing
  print line.
- Before starting **each batch** (not each host), run a connectivity
  healthcheck: `curl --max-time 3 <vpn_check_host>` (or `ping -c1`), where
  `vpn_check_host` defaults to a public, always-up address (e.g. `1.1.1.1`)
  and is overridable via `--vpn-check-host` / `AMATERASU_VPN_CHECK_HOST` env
  var. If the check fails: do **not** abort the in-flight batch (threads
  can't be force-killed cleanly anyway — see rejected alternative below);
  simply don't start the *next* batch. Poll every `VPN_CHECK_POLL_INTERVAL`
  until the check passes, then continue.
- Batches still run with `ThreadPoolExecutor(max_workers=fingerprint_workers)`
  internally (existing `--fingerprint-workers`, default 8 — but capped at
  `FINGERPRINT_BATCH_SIZE` effective concurrency since a batch only ever has
  4 hosts in flight at once).

This bounds the blast radius of a VPN drop to "one batch of 4, each with a
60s timeout + 1 retry" instead of "the whole fingerprint phase, possibly
dozens of hosts, with no timeout at all."

### 2. Streaming pipeline: 3 queues, no phase barriers

Today `triage` is itself a single sequential `for sub in
apex.state["subdomains"]` loop (`orchestrator.py:216-227`) — one host at a
time, no concurrency — and it only starts after **every** host has finished
fingerprint. The `hunt`/`validate` loop (`orchestrator.py:232-...`) is the
same shape and waits for all of `triage` to finish.

Restructure as three decoupled stages connected by `queue.Queue`:

```
fingerprint batch-producer (batches of 4, parallel within a batch)
        │  host done (success OR fingerprint_failed) →
        ▼
triage consumer (sequential, 1 host at a time)
        │  triage done for that host →
        ▼
hunt/validate consumer (sequential, 1 host at a time — unchanged shape)
```

- As soon as an individual host finishes its fingerprint job (inside a
  batch — doesn't wait for the rest of the batch), it's pushed onto the
  triage queue immediately.
- The triage consumer thread pulls hosts off that queue and runs the
  existing `triage_mod.run_triage(...)` body per host, unchanged except for
  model selection (see below).
- The hunt/validate consumer thread pulls triaged hosts off its queue and
  runs the existing per-host hunt worklist body (`orchestrator.py:238-...`)
  unchanged, one host at a time — this preserves the current FIFO ordering
  and budget bookkeeping (`hunts`, `max_hunts`, `ConsultLedger`) without
  introducing cross-host concurrency in the expensive LLM-calling phase.
- A host with `fingerprint_failed=True` still flows into triage/hunt: it has
  no fingerprint signal, so it falls through to the existing "root hunt, no
  signal" worklist branch (`orchestrator.py:254-256`) — same as a
  tier-filtered host today.
- The run is done when the fingerprint producer has exhausted all batches
  **and** both downstream queues are drained.

### 3. Triage model selection: confidence threshold, not population rank

The existing `TRIAGE_SONNET_CAP` ([[amaterasu-triage-sonnet-cap-design]])
picks the top-10 hosts by deterministic confidence **across the whole
fingerprinted population** — which requires knowing every host's score
before deciding any single host's model, fundamentally incompatible with
starting triage before fingerprint is fully done.

Replace it with a fixed threshold, decided independently per host as it
arrives:

```python
TRIAGE_SONNET_THRESHOLD = 0.7
```

```python
score = max((s.get("confidence", 0) for s in
             triage_mod.deterministic_signals(fp)), default=0)
triage_model = MODEL_MID if score >= TRIAGE_SONNET_THRESHOLD else MODEL_CHEAP
```

`--model` override still forces one model on every phase, unchanged. This
removes the fixed spend ceiling `TRIAGE_SONNET_CAP` gave (at most 10 sonnet
calls/run); the threshold gives a *quality* ceiling instead (only strong
deterministic signal earns sonnet) — acceptable trade explicitly approved in
favor of streaming.

### 4. Per-host phase telemetry

Add `Subdomain.set_phase(phase: str)` to `blackboard.py` (mirrors
`Apex.set_phase`):

```python
def set_phase(self, phase: str) -> None:
    self.state["phase"] = phase
    self.save()
```

Orchestrator calls `sd.set_phase(...)` at each per-host transition:
`"fingerprint"` (before the job), `"triage"` (before `run_triage`),
`"analyst"`, `"hunt"`, `"validate"`, `"done"` (after that host's worklist is
exhausted). `dashboard/backend/reader.py:65` already reads
`host_state.get("phase", "init")` — no reader change needed, it starts
reflecting real progress as soon as the orchestrator writes it.

### 5. Per-host agent-call transcripts

Every agent call (`triage`, `hunt`, `validate`, `consult`) writes its full
prompt + response to:

```
targets/<apex>/<host>/transcripts/<phase>-<unix_ts>.json
```

```json
{"phase": "hunt", "host": "...", "model": "...", "prompt": "...", "response": "..."}
```

`EventLog.emit` gets a new event type, `"agent_call"`, fired right after each
transcript write:

```python
elog.emit("agent_call", host=host, phase=phase,
          detail={"transcript_path": str(path), "model": model})
```

`events.jsonl` stays light (path reference only); the dashboard can fetch a
transcript on demand via its path instead of the line being inflated with
the full prompt/response text.

### 6. Honest STATUS line

Final STATUS line gains failure visibility:

```
STATUS done hosts=42 success=39 fingerprint_failed=3 tier_skipped=0
```

If `fingerprint_failed > 0`: the line reads `STATUS degraded ...` instead of
`STATUS done ...`, and the process exits with a non-zero exit code. This is
the fix for "Claude interpreted a VPN-dropped run as success" — degraded runs
are now distinguishable by both the printed line and the exit code, not just
by manually grepping `events.jsonl`.

## Rejected alternative: hard-abort in-flight fingerprint jobs on VPN drop

Considered killing in-flight threads immediately when the healthcheck fails
mid-batch. Rejected: Python threads can't be force-terminated mid blocking
call without subprocess-level `kill()` support that `runner_fn` doesn't
expose today, so "abort" would really mean "wait up to
`FINGERPRINT_JOB_TIMEOUT` anyway" — no real gain over just letting the
current batch's timeout/retry logic run its course and gating the *next*
batch on the healthcheck.

## Rejected alternative: per-host pipeline workers (4 concurrent host pipelines)

Considered giving each host its own fingerprint→triage→hunt→validate
pipeline, up to 4 running concurrently (one per batch slot). Rejected: would
put up to 4 hosts in `hunt`/`validate` (the expensive LLM-calling stage) at
once, multiplying sonnet/opus spend per run and breaking the existing
`max_hunts`/`ConsultLedger` budget bookkeeping, which assumes one
in-flight host at a time. The 3-queue design keeps fingerprint parallel
(where the VPN risk and I/O wait actually are) while keeping hunt/validate
strictly sequential (where the cost is).

## Testing

- `agent/tests/test_orchestrator.py`: fake `runner_fn` that times out for a
  specific host; assert 1 retry happens, then `fingerprint_failed=True` is
  set and the host still flows into triage/hunt via the no-signal branch.
- Batch healthcheck: fake VPN-check function that fails N times then
  succeeds; assert the next batch doesn't start until it passes, and that an
  in-flight batch isn't aborted.
- Triage threshold: hosts with confidence above/below 0.7 get
  `MODEL_MID`/`MODEL_CHEAP` respectively, independent of how many other hosts
  exist or what order they arrive in (no population-relative ranking).
- Streaming order: with a fake fingerprint producer that completes hosts out
  of input order, assert triage/hunt process hosts in completion order, not
  input order.
- `Subdomain.set_phase`: unit test asserting `state.json` per host reflects
  the current phase after each transition.
- `agent_call` events: assert a transcript file is written and the event's
  `detail.transcript_path` points to it.
- STATUS line: assert `degraded` + non-zero exit when any host has
  `fingerprint_failed=True`, `done` + exit 0 otherwise.

## Out of scope

- Dashboard frontend changes beyond what already reads `phase` —
  `HostsTable.jsx`/`Overview.jsx` already render `s.phase`/`t.phase`; no
  frontend code change needed for section 4.
- Transcript retention/rotation policy (transcripts dir will grow over long
  runs) — follow-up, not blocking this design.
- `TRIAGE_SONNET_THRESHOLD` as a CLI flag — fixed constant for now, matching
  the precedent set by `TRIAGE_SONNET_CAP`.
