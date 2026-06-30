# Hunt Act/Observe/Decide Loop — Design

**Date:** 2026-06-30
**Status:** Approved (design); pending implementation plan
**Branch target:** `feat/hunt-act-loop`

## Problem

The autonomous pipeline (`agent/`) is deterministic by design — scope, recon,
rank, RAG, report are code. The hunt phase dispatches an LLM agent per surface
item. Today that agent **can** send traffic (it holds `curl`/`burp`/`rag_search`
via `provider.py` `--allowedTools`, `max_turns=40`) but **nothing forces it to**,
and **nothing feeds probe results back into the loop**. Result: the agent can
emit a "candidate" finding having sent zero packets, and the worklist is fixed
before the loop runs, so a probe that reveals new surface never spawns a new
lead. The pipeline catalogs information instead of testing hypotheses like a
pentester.

Three concrete gaps in the current code:

1. **"Act" not enforced.** `orchestrator.py:475-480` sends the agent's JSON
   candidate straight to `add_candidate` → validate, with no check that it
   carries a real, in-scope sent request. Pure-hypothesis candidates pass.
2. **Static worklist, no pivot.** The worklist is built before the loop
   (`orchestrator.py:440`); a probe revealing a reflected param / new endpoint /
   error leak / auth differential does not enqueue a new lead. Each seed is
   tested once (`mark_tested`, line 469) and dropped. No hypothesis chaining.
3. **Consult is talk, not action.** The hunt can return a consult request
   (`orchestrator.py:471`) instead of probing; the senior advises in prose
   (`orchestrator.py:92`); the hunt re-runs and may consult again — the
   hunt↔analyst/consult oscillation that burns tokens with zero packets sent.

## Goal

Convert the hunt from "LLM opines → catalog" into "LLM acts → observes →
decides → escalates", without weakening the deterministic spine. All new control
logic is deterministic code between dispatches; the LLM only supplies *candidate*
pivots and *claimed* evidence, both verified by code.

## Scope

All four fixes, specced together:

1. **Evidence gate** — a candidate with no in-scope sent request is demoted to
   `hypothesis` and never validated or reported. Hybrid verification.
2. **Dynamic worklist / pivots** — probe observations become new leads, from
   both deterministic extraction and agent-emitted pivots, bounded.
3. **Senior returns an executable directive** — consult hands back a concrete
   next probe the hunt must run; no prose ping-pong.
4. **Per-host probe memory** — the hunt sees what it already tried on a host;
   RAG analyst result cached per `(host, vuln_class)`.

Out of scope: the phase machine, recon/rank/report phases, the interactive
plugin path, egress.

## Approach (chosen: A)

Extract the act/observe/decide logic into focused, testable modules rather than
growing `orchestrator.py` (already 878 lines / 44KB):

- `agent/evidence.py` — the gate (pure functions).
- `agent/pivots.py` — pivot extraction + the `Worklist` priority queue.
- Senior-directive change touches `agent/roles/senior.md` + `consult.py` +
  `orchestrator._run_consult`.
- Probe memory is a bounded per-subdomain field on the blackboard.

The orchestrator hunt phase shrinks to: pop lead → analyst → hunt → gate →
enqueue pivots → validate → record probe memory.

## Architecture & data flow

```
Worklist (priority queue, seeded from rank + playbook + root)
  │  pop highest-priority lead (impact/confidence first)
  ▼
analyst (RAG intel)   [cache-keyed per (host, vuln_class) — fix 4]
  ▼
run_agent("hunt")     agent has hands (curl/burp/rag), max_turns=40
  │   reply JSON: candidates[], pivots[], per-candidate {request, response}
  ▼
evidence.gate(candidate)                        ── fix 1, deterministic
  │  has req+resp? request host in-scope? burp-verify if up → evidence_source
  ├─ PASS → candidate (promote to validate)
  └─ FAIL → demote to "hypothesis" (logged, NOT validated, NOT reported)
  ▼
pivots.merge(from_agent, extract_pivots)        ── fix 2, both sources
  │  dedup vs tested/queued keys · scope-gate · depth < CAP · score
  ▼
Worklist.push(new_leads)   [shares max_hunts budget; priority-ordered]
  ▼
validate (only gated candidates) → confirm / kill
  │  impact-class killed → forced senior consult (existing safety net)
  ▼
per-host probe-memory scratch updated (tried + observed)  ── fix 4
```

Invariants:

- A candidate with no in-scope sent request never reaches validate or report.
  Hypotheses are logged for observability only.
- Pivots draw from the same `max_hunts` budget — total LLM hunts capped exactly
  as today; pivots only reorder which leads win. The `no_progress` guard
  (`orchestrator.py:551`) and `mark_tested` dedup still apply per lead.
- The phase machine is unchanged. New logic is deterministic code between
  dispatches.
- Backward compatible: a reply without `pivots`/`request`/`response` → zero
  pivots + gate-fail (demoted), never a crash.

## Component: `agent/evidence.py` (fix 1)

Pure, deterministic, no network of its own. The Burp check reuses an existing
burp handle passed in by the orchestrator.

**Candidate JSON contract** (new fields the hunt must emit per candidate):

```json
{
  "vuln_class": "ssrf",
  "request":  "GET /api?url=http://169.254.169.254/ HTTP/1.1\nHost: t.example.com\n...",
  "response": "HTTP/1.1 200 ...\n<body excerpt>",
  "rationale": "...", "confidence": 0.7, "poc": "...", "proof_note": "..."
}
```

**API:**

```python
def has_probe_evidence(cand: dict) -> bool
    # non-empty request AND non-empty response strings

def request_host(cand: dict) -> str | None
    # parse Host: header / request-line URL from cand["request"]

def gate(cand, in_scope, scope_audit_fn, *, burp=None) -> dict
    # returns {"verdict": "candidate"|"hypothesis",
    #          "evidence_source": "burp"|"self"|"none",
    #          "reason": "<why demoted>"}
```

**Gate logic (ordered, fail-closed):**

1. `has_probe_evidence` false → `hypothesis`, source `none`, reason `no_probe`.
2. `request_host` not in scope (reuse `scope_gate`/`scope_audit`) →
   `hypothesis`, reason `out_of_scope_probe`. (Tightens the existing post-PoC
   audit — now also blocks pre-validate.)
3. `burp` provided and up → look up the claimed request in Burp history;
   match → `candidate`/`burp`; no match → `hypothesis`, reason
   `unverified_vs_burp`.
4. `burp` absent/down → `candidate`/`self` (accept self-report, tagged).

**Orchestrator wiring** (replaces blind `add_candidate(cand)` at
`orchestrator.py:477`):

```python
g = evidence.gate(cand, in_scope, scope_audit, burp=burp_handle)
elog.emit("evidence", host=..., phase="hunt",
          detail={"verdict": g["verdict"], "source": g["evidence_source"],
                  "reason": g["reason"]})
if g["verdict"] == "hypothesis":
    sd.add_hypothesis(cand, g)     # logged, not validated
    continue
cand["evidence_source"] = g["evidence_source"]
sd.add_candidate(cand)             # → validate as today
```

**Blackboard** (`blackboard.py`): add `add_hypothesis()` + a `hypotheses[]` list
in subdomain state — visible to dashboard / `cost_report`, never promoted to
confirmed or report.

## Component: `agent/pivots.py` + `Worklist` (fix 2)

**Worklist — priority queue replacing the flat list at `orchestrator.py:444`:**

```python
@dataclass(order=True)
class Lead:
    priority: float                  # sort key (negated score: impact+conf first)
    url: str; host: str; param: str
    vuln_class: str
    seed: dict | None
    case: str                        # "root"|"cve"|"ranked"|"pivot"
    depth: int = 0                   # 0 = seed; pivots = parent.depth + 1

class Worklist:
    def __init__(self, seeds: list[Lead]): ...      # heapify
    def pop(self) -> Lead | None
    def push(self, lead: Lead) -> bool              # False if rejected
    def key(self, lead) -> str                      # same fmt as orchestrator.py:445
```

- `push` rejects when: `depth > PIVOT_DEPTH_CAP` (default 2), key already in the
  `tested` set or already queued, or host fails the scope gate. Returns bool so
  the orchestrator logs accepted/rejected counts.
- Priority score: `impact_weight(vuln_class) + confidence`. Impact classes
  (rce/ssrf/idor/auth) sort ahead of low-value. Pivots inherit the parent score
  plus a small bonus when the spawning probe showed a positive signal.
- **Shares `max_hunts`:** loop stays `while worklist and hunts < max_hunts`.
  Pivots compete for the ceiling, best-first; they do not raise it.

**Pivot extraction — two sources, merged + deduped:**

```python
def extract_pivots(reply_raw: str, responses: list[str], parent: Lead) -> list[Lead]
    # deterministic regex scan of probe response bodies/headers
def from_agent(reply_data: dict, parent: Lead) -> list[Lead]
    # reply["pivots"] = [{"url","param","vuln_class","why"}] → Leads
def merge(agent_leads, extracted, parent) -> list[Lead]   # dedup by key
```

Deterministic extractors (high-signal only — avoid noise):

| Signal in response | Derived lead |
|---|---|
| param value reflected unescaped in body | `xss` / `ssti` on that param |
| new same-scope URL in `Location:`/links/JS | recon lead, class `""` (re-triaged) |
| stack trace / framework error (`SQLSTATE`, `Traceback`, `at java.`) | `sqli`/`rce` on the input |
| `403→200` or length delta on auth/IDOR vary | `idor`/`auth-bypass` |

**Orchestrator wiring** (after the gate block):

```python
new = pivots.merge(pivots.from_agent(data_obj, lead),
                   pivots.extract_pivots(hres["raw"], responses, lead), lead)
acc = sum(worklist.push(l) for l in new)
elog.emit("pivot", host=..., detail={"found": len(new), "accepted": acc,
                                     "depth": lead.depth + 1})
```

Bounds recap: depth cap 2 · shared `max_hunts` · scope-gated · deduped ·
`no_progress` guard still breaks a dead host. New constant `PIVOT_DEPTH_CAP` in
`config.py`.

## Component: senior executable directive (fix 3)

Goal: kill the consult talk-loop / oscillation. Today the senior advises in prose
(`orchestrator.py:92`), the hunt re-runs, and can consult again.

**Senior output contract** (`agent/roles/senior.md` persona + `_senior_body`):
the senior must end with a `next_probe` directive, not just advice:

```json
{
  "next_probe": {
    "action": "send",
    "request": "GET /redirect?u=http://attacker/ HTTP/1.1\nHost: t.example.com\n...",
    "expect": "302 to attacker host = open redirect; chain to SSRF via ...",
    "vuln_class": "ssrf"
  },
  "advice": "<short why>"
}
```

The senior stays **advice-only** — it sends no traffic itself (unchanged safety
property). It hands the hunter an exact request to run.

**`_run_consult` change** (`orchestrator.py:80-110`):

- After the senior reply, feed `next_probe` into the continued hunt
  (`_hunt_body_with_advice`) as a **mandatory action**: "Execute this exact
  request, report request + response. Do NOT consult again on this lead."
- Enforce in code: the continued hunt's reply runs through `evidence.gate` like
  any other. A consult request returned from a *post-directive* hunt on the same
  `lead_key` is **rejected** — the `ledger` already caps per-lead
  (`consult.py:65`); flip the semantics so the 2nd consult on a lead is dropped,
  not spent. The loop terminates.

**Telemetry:** the `consult` event (`orchestrator.py:110`) gains
`had_directive: bool` + `executed: bool` to detect a senior that failed to
return an actionable probe.

Net: one consult → one concrete probe → gated result. No prose ping-pong.

## Component: per-host probe memory (fix 4)

Problem: `fresh_intel` is recomputed from RAG each loop item
(`orchestrator.py:457`); the hunt re-reasons from scratch and does not know what
it already probed → analyst↔hunt re-query churn.

**Bounded per-subdomain scratch on the blackboard** (a record, not a transcript
dump):

```python
# blackboard.py — per-subdomain state
sd.state["probe_memory"] = [
  {"url": "...", "param": "u", "vuln_class": "ssrf",
   "probe": "GET /redirect?u=...", "observed": "302 to localhost, no SSRF",
   "verdict": "hypothesis", "ts": ...},
  ...
]   # capped: last PROBE_MEMORY_CAP=20 entries per host (ring); body stays small
```

- Written after each gated result via `add_probe_memory(lead, cand, verdict)`.
- Injected into the next `_hunt_body` for the **same host** as a compact block:

  ```
  # ALREADY PROBED ON THIS HOST (don't repeat — build on these):
  - u=ssrf: 302 to localhost, no SSRF [hypothesis]
  - id=idor: 403 unchanged [killed]
  ```

- Bounds: `PROBE_MEMORY_CAP=20` + each `observed` truncated (~120 chars).
  Constant in `config.py`.

**RAG analyst dedup:** cache the analyst result per `(host, vuln_class)` in a
small in-run dict so the same RAG query is not re-run across pivot items on one
host (reuse the `consult-cache.json` pattern). Directly cuts the oscillation
token cost.

## Error handling & telemetry

Fail-closed, never-crash — matches the existing spine discipline:

- Malformed/empty hunt reply → no candidates, no pivots, gate sees nothing →
  loop continues, `no_progress++`. Same as today.
- `evidence.gate` exceptions (bad request parse, Burp raise) → caught → demote
  to `hypothesis` (never promote on error). Burp-down ≠ hunt-down: fall to `self`.
- `Worklist.push` on a garbage lead (missing url/host) → rejected, counted,
  dropped. Never enqueues an unscoped/dup lead.
- Pivot extractors wrapped — a regex/parse failure yields zero pivots, never
  aborts the host.
- Senior with no `next_probe` → treated as plain advice (back-compat);
  `had_directive:false` logged.

**New event types** (via existing `elog.emit`, consumed by `graph.py` /
`cost_report.py` / dashboard):

| event | detail | answers |
|---|---|---|
| `evidence` | verdict, source, reason | how many candidates were real probes vs catalog |
| `pivot` | found, accepted, depth | is the agent chaining hypotheses |
| `consult` (extended) | had_directive, executed | did the consult produce an action |
| `hypothesis` | vuln_class, reason | what got demoted (the cataloging failure mode) |

These make the cataloging failure mode observable: a run where `evidence`
verdicts are mostly `hypothesis` and `pivot.accepted ≈ 0` = the agent cataloging,
not pentesting. Surfaces in the map / cost_report.

No new persistent files beyond the `probe_memory` / `hypotheses` blackboard
fields and the existing `consult-cache.json` pattern.

## Testing

All deterministic, offline (`--mock` / `FakeProvider`), matching `agent/tests`
style.

**`evidence.py` — `test_evidence.py`:**

- req+resp present, host in-scope, no burp → `candidate`/`self`
- missing request → `hypothesis`/`no_probe`
- request `Host:` out-of-scope → `hypothesis`/`out_of_scope_probe`
- burp up + match → `candidate`/`burp`; burp up + no match →
  `hypothesis`/`unverified_vs_burp`
- burp raises → falls to `self`, no exception
- malformed request string → `request_host` None → demoted

**`pivots.py` — `test_pivots.py`:**

- `Worklist` pop order = priority (impact before low-value)
- `push` rejects: depth > cap, dup key, out-of-scope host → returns False, counted
- each deterministic extractor: reflected param → xss, stack trace → sqli,
  Location → recon lead, status-delta → idor
- `merge` dedups agent + extracted on same key
- pivots share budget: a queue with N seeds + pivots still stops at `max_hunts`

**Orchestrator integration (`test_smoke_pipeline.py` extension, FakeProvider
scripted):**

- hunt reply with valid req/resp → candidate validated → confirmed
- hunt reply no req/resp → demoted, validate NOT called, not in report
- hunt reply with `pivots[]` → new lead enqueued + hunted (assert FakeProvider
  got the pivot prompt), bounded by depth cap
- senior `next_probe` → continued hunt receives mandatory-execute body; 2nd
  consult on same lead rejected (no oscillation)
- probe_memory injected into 2nd hunt body for same host (assert prompt contains
  "ALREADY PROBED")

**Regression:** existing tests pass unchanged except where the gate now demotes
evidence-less candidates — update those fixtures to carry req/resp (they test
promotion, not catalog).

## New constants (`agent/config.py`)

- `PIVOT_DEPTH_CAP = 2`
- `PROBE_MEMORY_CAP = 20`
- `impact_weight()` map (or reuse the existing `_is_impact` set for the weight).

## Files touched

| File | Change |
|---|---|
| `agent/evidence.py` | new — the gate |
| `agent/pivots.py` | new — extraction + `Worklist` |
| `agent/orchestrator.py` | hunt phase rewired to queue + gate + pivots + memory |
| `agent/consult.py` | per-lead semantics: drop 2nd consult, not spend |
| `agent/blackboard.py` | `add_hypothesis`, `hypotheses[]`, `add_probe_memory`, `probe_memory[]` |
| `agent/personas.py` | hunt body emits pivots/req/resp; consume probe-memory block |
| `agent/roles/senior.md` | `next_probe` directive contract |
| `agent/config.py` | `PIVOT_DEPTH_CAP`, `PROBE_MEMORY_CAP`, impact weight |
| `agent/tests/test_evidence.py` | new |
| `agent/tests/test_pivots.py` | new |
| `agent/tests/test_smoke_pipeline.py` | integration cases |
```