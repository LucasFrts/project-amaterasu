# amaterasu Reasoning Layer — Design Spec

**Date:** 2026-07-08
**Status:** Approved for planning
**Scope:** New persistent offensive-reasoning layer for the hunt pipeline: a two-tier
RAG memory, an event-driven Strategist, a retrieval-first hunter, and an impact-bet
gate. Covers four implementation slices; each slice gets its own plan.

---

## 1. Goal

Give amaterasu a persistent offensive reasoning thread that survives the whole hunt
(and across runs of the same target), so it:

- keeps a living **theory of the target** (hypotheses + strategy) that updates on every
  piece of evidence;
- **adapts strategy in real time** — re-ranks surface, spawns/kills leads;
- **validates impact across environments** (identity/egress matrix) before promotion;
- acts with **autonomy and precision**;
- puts **less context directly in the LLM** — nothing is injected by push; the agent
  self-questions, retrieves from RAG/memory, then validates.

### Core principle: pull, not push

Today the hunter prompt dumps `probe_memory[-10]` + full `intel`. The new principle:
**nothing injected directly**. The agent asks itself a question ("which CVEs apply
here?"), retrieves via RAG/memory tools, validates a payload, then acts. All context
is retrieval-mediated.

### What exists today (baseline)

> Verified against `main` on 2026-07-09 (heads: SP4 co-pilot slice-3, browser
> driver-swap). Anything below that a slice assumes MUST be re-checked against
> code, not this list.

- **Blackboard** (`agent/blackboard.py`, `state.json` per host): `surface`,
  `fingerprint`, `suspected`, `tested`, `candidates`, `hypotheses`, `probe_memory`
  (ring cap `PROBE_MEMORY_CAP` in `config.py`, currently 10), `confirmed`,
  `inflight_hunt`. Deterministic structured truth.
- **Persistence layout — NO run-id today.** State lives per **apex**:
  `targets/<apex>/state.json`, `targets/<apex>/<host>/state.json`,
  `targets/<apex>/events.jsonl`, `consult-cache.json`, `consults.jsonl`. A run is
  **resumable and reuses the same apex dir** (the phase machine + `inflight_hunt`
  resume in place); `events.jsonl` is appended across resumes. There is **no run
  boundary primitive** — `RunMemory`'s "reset each run" (§2.1) has nothing to key
  on yet. Slice 1 must introduce a run-id / run marker (see Slice-1 plan).
- **Hunter** (`agent/orchestrator.py` `_hunt_body`): each lead is a near-fresh spawn
  seeded with triage seed + `probe_memory[-10]` + `carry_forward` + full `intel`.
  Little cross-lead memory; no evolving target theory. Note `intel` is **triple-use**
  — it also feeds `_senior_body` (consult) and `_hunt_body_with_advice`; dropping the
  hunter dump (§4) must not starve the senior path.
- **Consult** (`agent/consult.py` + senior role, driven by `_run_consult` in
  `orchestrator.py`): *reactive* only — fires when the hunter is stuck WITH evidence.
  Budget-bounded (`ConsultLedger`), situation cache.
- **Consult shadow A/B** (`agent/consult_shadow.py`, `ShadowRunner`): on every real
  (cache-miss) senior dispatch, `_run_consult(shadow=…)` also runs a `claude-fable-5`
  senior on the SAME input in a daemon thread and appends both sides to
  `targets/<apex>/consults.jsonl`. Read-only hands only; never feeds back into the
  hunt; every failure swallowed. **The Strategist (§3.6) must WRAP `_run_consult`,
  not replace it — this side-car + `ConsultLedger` gating stay intact.**
- **RAG** (`rag/`): `bge-small` + Chroma; feeds `Apex.intel` (writeups + CVEs), today
  injected as the `intel` list in the prompt. MCP tool is
  `mcp__rag__rag_search(query, k, impact)` — §4.2's `intel_search` is an alias to
  add, not an existing name.
- **Events**: `events.jsonl` (`agent/telemetry.py` `EventLog`) already drives
  `agent/graph.py` and `agent/cost_report.py`. `MemoryWriter` (§2.3) reads this same
  stream and MUST be defensive: unknown/new event kinds → skip, never crash.
- **Second writers (SP4).** `agent/copilot.py`, `agent/crawl.py`, the `TrafficSource`
  protocol + `BurpBackend`, and `agent/browser.py` also write surface to the
  blackboard and emit events (dashboard co-pilot path). Memory ingestion cannot assume
  the orchestrator is the only producer.
- **Chrome MCP (`chrome` in `agent/mcp/amaterasu-mcp.json`)** is reachable by the hunt
  agent and currently leaks the real host IP (no `--proxyServer`/WebRTC-off; host has
  no VPN). The retrieval-first hunter (§4) adds autonomy — it MUST NOT steer to
  chrome-driven validation until that leak is fixed.
- **Replay/diff**: `agent/replay.py` (`replay_matrix(instance, *, owner_identity,
  other_identity, scope_gate, send_fn, confirm)` → own/cross/unauth) + `agent/diff.py`
  (`classify(*, instance, baseline_body, cross, unauth, own_other_body)` → deterministic
  IDOR/BAC verdict list).

### Non-goals

- **No global (cross-target) memory.** Avoids leaking scope/context between programs
  and false positives from over-generalization. Memory is per-run and per-target only.
- The Strategist **never confirms** a finding. Confirmation stays with the deterministic
  validate/replay/scope layers.
- No new "environment" is invented for impact validation — we orchestrate the existing
  identity matrix + egress tiers.

---

## 2. Memory model (two tiers)

The blackboard stays as **deterministic structured truth**. Memory is the **semantic /
narrative layer on top** (hypotheses, process, dead-ends, reflections). Memory never
replaces the blackboard; it complements it. Ingestion (event → memory record) is
deterministic code; recall is semantic. Both tiers are RAG collections on the existing
`bge-small` + Chroma stack.

### 2.1 `RunMemory` (per-run, ephemeral)

- Working memory of the CURRENT run. Reset each hunt.
- Ingests every event: probes, candidates, kills, senior advice, surface deltas,
  Strategist reflections.
- Location: `targets/<apex>/<run-id>/run-memory/` (separate Chroma collection).
- Answers: *"what did I already try on this param / host in this run?"*

### 2.2 `TargetMemory` (per-apex, durable)

- Survives across runs of the SAME apex. Location: `targets/<apex>/memory/`.
- Holds distilled theory + dead-ends + open hypotheses.
- At run end, the Strategist distills RunMemory → TargetMemory (only what is worth
  retaining).
- **Dedup + staleness:** each record carries a fingerprint-hash + timestamp. A dead-end
  may be re-tested if the app changed → recall flags it `stale` (re-check), never
  auto-suppresses. Dedup on stable identifying fields (host + class + claim).
- At run start, seeds the Strategist: *"what do I already know about this target?"*

### 2.3 `MemoryWriter` (deterministic ingestion)

- Listens to the same `events.jsonl` that feeds `graph.py` / `cost_report.py`.
- Converts events → memory records. **Zero LLM here.**
- Corrupt/absent store → empty memory, never crash (mirrors `ConsultLedger` cache
  best-effort pattern).

---

## 3. The Strategist (event-driven reasoning loop)

New component, `MODEL_HEAVY` tier (DS_PRO + max thinking under the default provider;
opus under `--provider claude-code`). Maintains the living offensive **theory of the
target**. Generalizes today's reactive `consult` into a proactive, persistent loop.

### 3.1 Triggers (deterministic)

- N probes since last reflection (e.g. 8)
- an impact-class finding promoted
- an impact-class lead killed
- unexpected new surface (recon delta)
- **floor:** min 60s between reflections
- **ceiling:** max 1 per lead
- Gating reuses the `ConsultLedger` pattern (budget proportional to hosts, cache keyed
  on state-hash) so it never undoes the token savings.

### 3.2 Input (all pull, no dump)

Blackboard state-hash + the Strategist's own recall of RunMemory + TargetMemory. It
*asks* memory; it is never handed a dump.

### 3.3 Output — `TargetTheory` object

```
TargetTheory:
  hypotheses: [{claim, evidence_for, evidence_against, confidence, next_move}]
  strategy:   {focus_class, why, deprioritized: [classes]}
  impact_bet: {claim, needs_to_confirm}   # links to §5 validation
```

Persisted to RunMemory as a reflection record; distilled to TargetMemory at run end.

### 3.4 What the theory drives (deterministic effects)

1. **Re-rank** remaining surface (reorder `suspected` / leads by hypothesis confidence)
2. **Spawn / kill** leads (new hypothesis → new lead; dead hypothesis → prune leads)
3. Produce the **briefing** that seeds the next hunter (§4)

### 3.5 Determinism boundary

- **Code:** trigger detection, gating/budget, ingestion, applying the re-rank, pruning.
- **LLM (judgment):** the reflection itself — connecting weak evidence, forming/killing
  a hypothesis, choosing focus.

### 3.6 Relationship to today's `consult`

The Strategist becomes the reasoning brain. The senior-consult stays as a **deep-dive
tool** the Strategist (or the hunter) invokes on a specific dead-end. `consult` is not
discarded — it becomes an arm of the reasoning layer.

---

## 4. Retrieval-first hunter

`_hunt_body` stops dumping `probe_memory[-10]` + raw `intel`. The prompt becomes minimal;
the hunter **pulls** what it needs. Explicit reasoning pattern: *self-question → retrieve
→ validate → act.*

### 4.1 New hunter prompt (~15 lines)

```
BRIEFING (from Strategist):
  current target theory (1-2 lines)
  directive: focus <class> on <target> because <reason>
  impact_bet to prove
+ rules of engagement (scope, no-destructive) — unchanged
+ tool surface (below)
# NO probe_memory dump, NO raw intel
```

### 4.2 Recall tool family

- `mcp__memory__recall(query)` — semantic over RunMemory + TargetMemory. E.g. *"already
  tested this param? dead-ends on this host?"* Returns compact top-k + a `stale` flag
  when the hit comes from older TargetMemory.
- `mcp__rag__intel_search(query)` — the existing `rag_search`. The hunter asks *"which
  CVEs for Next.js 14 image-proxy?"* → receives writeups/CVEs → **only then** builds and
  validates the payload.

### 4.3 Concrete flow

```
hunter receives briefing: "focus SSRF on image-proxy, Next.js 14"
  → self-question: "which CVEs in this context?"
  → mcp__rag__intel_search("Next.js 14 image optimization SSRF CVE")
  → receives CVE-2024-xxxx + PoC pattern
  → mcp__memory__recall("image-proxy param already tested?")
  → "not tested this run; TargetMemory: tried on v13, patch changed [stale]"
  → validate payload against the live target via mcp__burp
  → candidate OR consult OR kill
```

### 4.4 Why this cuts tokens

The large dump leaves the prompt; context enters on demand and only the relevant top-k.
The Strategist's cost is partly paid by the leaner hunter. Fewer hunt↔analyst
oscillations (a focused briefing cuts the flip-flop that burned tokens historically).

### 4.5 Write-back

Every probe/candidate/kill already emits an event → `MemoryWriter` ingests → becomes
recall for the next lead. The loop closes itself.

---

## 5. Impact validation across environments

The theory's `impact_bet` only promotes after confirmation on the existing
identity/environment matrix:

- Reuse `replay.py` / `replay_matrix` (own / cross / unauth) — the same PoC replayed
  under 3 identities → `diff.classify` gives a deterministic IDOR/BAC verdict.
- The 7-Q gate (`validate`) still owns the final promote. The theory **proposes** impact;
  the deterministic validation **confirms**. The Strategist never confirms alone
  (respects the 3 safety layers).
- "Diverse environments" = identity matrix + (where applicable) egress tiers. No invented
  environment — orchestrate what already exists.

---

## 6. Safety & error boundaries

- Corrupt/absent recall → empty memory, never crash (`ConsultLedger` cache pattern).
- Stale TargetMemory never auto-promotes — only flags re-check.
- Scope gate unchanged; memory never bypasses scope (recall is read-only over
  already-scope-gated events).
- Strategist budget fail-safe: exhausted → hunt continues without a new reflection
  (degrade, don't block). Wired into the existing watchdog (MCP read / API timeouts).

---

## 7. Testing (all deps injectable + `--mock`)

- `RunMemory` / `TargetMemory`: store fakes; ingestion tested with a synthetic
  `events.jsonl`; dedup/staleness with a controlled fingerprint-hash.
- Strategist: `FakeProvider` records calls; deterministic theory in→out; triggers /
  floor / ceiling tested without an LLM.
- Recall tools: mocked return; assert the hunter prompt contains **no** dumps.
- `--mock` runs the whole loop offline.

---

## 8. Slicing (spec → plan → impl per slice)

- **Slice 1 — Memory:** `RunMemory` + `TargetMemory` + `MemoryWriter` (deterministic
  ingestion of `events.jsonl`) + `mcp__memory__recall`. Testable in isolation, does not
  touch the hunter yet.
- **Slice 2 — Retrieval-first hunter:** reshape `_hunt_body` (drop dumps) +
  self-question→recall flow. Delivers token savings here already.
- **Slice 3 — Strategist:** event-driven loop + `TargetTheory` + re-rank/spawn/kill +
  briefing. Consumes slices 1-2.
- **Slice 4 — Impact-bet in validation:** wire `impact_bet` → `replay_matrix` → 7-Q gate.

This spec covers all four; plans come one at a time, Slice 1 first.
