# Fable Shadow-Senior + Consult Compare Panel

**Date:** 2026-07-07
**Status:** approved-for-planning
**Author:** brainstormed with Lucas

## Problem

The senior-consult layer (`agent/consult.py` + `orchestrator.py:_run_consult`) is the
one place the hunt loop reaches for a stronger model at key moments. Today it runs on
**one** provider (DeepSeek, `MODEL_HEAVY` = DS_PRO + max thinking; or opus under
`--provider claude-code`). We want to see how a **different** senior — Claude **Fable 5**
(`claude-fable-5`) — would answer the *exact same* consult, so we can compare the two
seniors' guidance and understand the hunter↔senior communication.

Two constraints from the user:

1. **A/B, zero pipeline change.** The live flow stays byte-for-byte as it is today.
   DeepSeek still dispatches and drives the hunt. Fable runs *simultaneously* as a pure
   side-car whose output is never fed back into the hunt.
2. **Visualize both conversations** side-by-side to compare, in the existing dashboard.

### What the communication is today (baseline, for reference)

- **Hunter → senior** is NOT free reasoning. The hunter returns a gated JSON *consult
  request* (`consult.py:validate_request`): whitelisted `reason`
  (`blocked` / `strong_candidate` / `unknown_surface` / `needs_chaining`) plus a concrete
  `signal` and a non-empty `tried` list (the evidence bar). The hunter's chain-of-thought
  is not passed.
- **What the senior receives** (`orchestrator.py:_senior_body`): the request object + host
  `FINGERPRINT` + `TRIAGE SEED` + `RAG INTEL` for the class. Structured context, not the
  hunter's transcript.
- **Senior → hunter** (`roles/senior.md`): a JSON object — `assessment` (is it real +
  why), `next_steps[]` (action/why/expect), `tool`, `stop_if` (kill condition),
  `confidence`, and a mandatory `next_probe` (exact raw HTTP request). So the reply carries
  the *why* and the *expected proof*, not just a command — but `_hunt_body_with_advice`
  mostly weaponizes `next_probe` into a hard "execute this EXACT probe, do NOT consult
  again."
- **Reasoning is discarded.** On the DeepSeek path `reasoning_content` is captured into
  telemetry (`deepseek/agent_loop.py` `thoughts_sink`, last 15 turns, truncated) but only
  for the hunt loop; on the Claude path (`claude -p --output-format json`) reasoning is not
  captured at all. There is no clean transcript to compare today.

## Goals

- Run a **Fable shadow senior** on every real (cache-miss) consult, with the *same* input.
- Capture **full** exchange for both sides: request + context, both final JSON advice
  objects, and **both reasoning traces**.
- Show paired conversations **side-by-side** in a new dashboard "Consults" panel.
- **Never** alter the live hunt: no added latency, no logic change, failure-isolated.
- Off by default; opt-in per run.

## Non-goals (YAGNI)

- No auto-scoring / LLM-judge of which senior is "better" — comparison is by eye.
- No fan-out to models beyond Fable.
- No rerun/replay UI, no editing of consults.
- Fable's advice is **never** fed back into the hunt (it does not drive, does not confirm).

## Design

### 1. Principle — pure side-car

The live pipeline is unchanged. DeepSeek senior still dispatches and drives the hunt
exactly as today (`_run_consult`). The Fable shadow reads the same input, runs in a
**background daemon thread**, and only writes a comparison record. If it errors, times
out, or the run ends before it finishes, the hunt never notices.

### 2. Hook point

`_run_consult` (`orchestrator.py:150`), inside the real-dispatch block
(`if advice is None:`, lines 160-169). At that point we hold every pairing input:
`item`, `req`, `intel`, the fingerprint (`sd.state["fingerprint"]`), and — after the DS
call — `sres` / `advice`. This is the sole injection point.

- **Cache-hit consults are skipped** (no shadow). A cache hit means DeepSeek itself did
  not recompute, so there is no fresh DS answer to pair against; shadowing it would pay for
  Fable twice on the same situation. Documented behavior.

### 3. New module `agent/consult_shadow.py`

```python
def shadow_senior(body, *, model, mcp_config, allowed_tools, timeout) -> dict:
    """Shell a Claude senior over stream-json, capturing reasoning + final advice.

    Returns {advice, reasoning, raw, model, latency_ms, status}.
    status in {"ok","error"}. Never raises."""
```

- Shells `claude -p <body> --model <model> --output-format stream-json
  --include-partial-messages --permission-mode bypassPermissions
  --mcp-config <cfg> --strict-mcp-config --allowedTools <senior read-only set> ...`.
- Parses the stream: **thinking deltas → `reasoning`**, final `result` text → `raw`; then
  `dispatch.extract_json(raw) → advice`.
- Uses the **same read-only senior hands** as the real senior (`rag_search` +
  `mcp__burp` read + evidence files), the same `in_scope`, and the same ROE, so Fable's
  answer is comparable and stays read-only + in-scope.
- Reuses the same `_LIMIT_MARKERS` handling as `provider.py`: a usage/auth/limit notice →
  `status:"error"`, `advice:{}` — never parsed as advice.

```python
class ShadowRunner:
    """Owns a daemon thread pool + an append lock over consults.jsonl."""
    def submit(self, pair_stub: dict, body: str, ...) -> None: ...   # fires Fable in bg
    def join(self, timeout: float = 120.0) -> None: ...              # best-effort drain
```

- `submit` writes the DS-side record synchronously, then spawns the Fable call in the
  background; when Fable returns it appends the `fable` half under a lock.
- `join` is called at run teardown (best-effort). Still-pending → left as `pending`.

### 4. DeepSeek-side reasoning capture (additive)

One additive line in `DeepSeekProvider.complete` (`deepseek/provider.py:~141`):
`self.last_thoughts = thoughts_sink` after `run_loop` returns. The recorder reads
`provider.last_thoughts` immediately after the DS senior dispatch in `_run_consult`. No
existing behavior changes; `thoughts_sink` is already built for telemetry.

(On `--provider claude-code`, the DS-side "reasoning" is unavailable the same way it is
today; the record stores `reasoning: null` for that side. Out of scope to add Claude-path
reasoning to the *primary* senior here — the shadow feature does not require it.)

### 5. Storage — `targets/<apex>/consults.jsonl` (two-phase, append-only)

Two record kinds, merged by `consult_id`:

**DS record (written synchronously on consult):**
```json
{
  "consult_id": "<apex>-<host>-<n>",
  "ts": 1720358400.0,
  "host": "api.example.com",
  "url": "https://api.example.com/v1/orders/42",
  "vuln_class": "idor",
  "request": {"reason": "...", "signal": "...", "tried": ["..."], "host": "...", "vuln_class": "..."},
  "context": {"fingerprint": {...}, "triage_seed": "...", "rag_intel": [...]},
  "deepseek": {"advice": {...}, "reasoning": "...", "raw": "...",
               "model": "deepseek-v4-pro", "latency_ms": 41230, "cost_usd": 0.03},
  "fable": {"status": "pending"}
}
```

**Fable update (appended when the bg thread returns):**
```json
{"consult_id": "<apex>-<host>-<n>", "kind": "fable_update",
 "fable": {"advice": {...}, "reasoning": "...", "raw": "...",
           "model": "claude-fable-5", "latency_ms": 68120, "status": "ok"}}
```

- Append-only + `consult_id` merge → crash-safe and thread-safe (single append lock, like
  the evidence-counter lock in `orchestrator._instrument_runner`).
- Heavy transcripts stay **out of `events.jsonl`** (keeps the graph lean per CLAUDE.md).
  A lightweight `consult_shadow` pointer event (host/phase/consult_id, no transcript) may
  go to the timeline for correlation.

### 6. Dashboard "Consults" panel

- **Backend**: `dashboard/backend/reader.py:parse_consults(apex_dir)` reads
  `consults.jsonl`, merges DS + `fable_update` by `consult_id`, returns pairs ordered by
  `ts`. New route `GET /api/consults/<apex>` in `dashboard/backend/main.py`.
- **Frontend**: new screen under `dashboard/frontend/src/screens/`. One card per consult:
  - Header: host / url / vuln_class + the request (`reason`, `signal`, `tried`) and context
    summary.
  - Two columns **DeepSeek | Fable**: `assessment`, `next_steps`, `next_probe`,
    `confidence`, `stop_if`, plus a collapsible **reasoning** block per side.
  - Field-level highlights: confidence delta; `next_probe` same/different flag.
  - Fable `pending` → spinner; `error` → error chip; DS side always present.
  - Polls the endpoint on the dashboard's existing interval.

### 7. Toggle + cost

- **Off by default** — normal runs pay nothing and are byte-for-byte identical.
- Enable with `--consult-shadow` (orchestrator CLI). Model overridable via
  `--consult-shadow-model` (default `claude-fable-5`).
- Consults are rare (budget `max(1, ceil(hosts/5))`, 1 per lead), so even when on the
  extra cost is bounded.

### 8. Failure modes — all resolve to "hunt unaffected"

| Case | Behavior |
|---|---|
| Fable call errors / times out | `fable.status:"error"`, panel shows chip, DS half intact |
| Run ends before bg thread done | `join(120s)` best-effort; still-pending → `pending` in panel |
| `claude-fable-5` unauthed / unavailable | provider returns `""` (limit-marker path) → `status:"error"` |
| Fable returns non-JSON | `advice:{}`, `raw` preserved, `status:"ok"` (comparison still shows prose) |
| Concurrent consults (fingerprint pool) | single append lock serializes `consults.jsonl` writes |
| Shadow disabled | no `consults.jsonl` writes; flow + existing consult tests identical |

The shadow thread wraps everything in a top-level try/except → records `error`, never
raises into the hunt.

## Testing

- **Pair-schema builder** — DS record + fable_update have the documented shape
  (FakeProvider for the Fable side).
- **Reader merge** — `parse_consults` merges DS + `fable_update` by `consult_id`; orders by
  `ts`; a lone DS record (no update yet) surfaces `fable.status:"pending"`.
- **Thread-failure isolation** — a Fable dispatch that raises → `status:"error"`, no
  exception escapes, DS record intact.
- **Disabled = no-op** — `--consult-shadow` off writes no `consults.jsonl`; existing
  `test_consult*` suites pass unchanged (proves zero pipeline change).
- **Reasoning capture** — `shadow_senior` extracts thinking deltas from a canned
  stream-json fixture into `reasoning`; DS `last_thoughts` accessor populated.
- **Backend** — `GET /api/consults/<apex>` returns merged pairs; empty when file absent.
- **Frontend** — pair-card renders both columns, collapsible reasoning, pending/error
  states, next_probe same/different flag (follows existing `explain.test.js` pattern).

## Open questions

None blocking. Deferred (future, if wanted): Claude-path reasoning for the *primary*
senior; per-field automatic diff scoring; multi-model fan-out.

## Files touched

- **New**: `agent/consult_shadow.py`, `agent/tests/test_consult_shadow.py`,
  `dashboard/frontend/src/screens/Consults.jsx` (+ test).
- **Edited (additive)**: `orchestrator.py` (`_run_consult` shadow hook, CLI flags, teardown
  `join`), `agent/deepseek/provider.py` (`self.last_thoughts`),
  `dashboard/backend/reader.py` (`parse_consults`), `dashboard/backend/main.py` (route),
  `dashboard/frontend/src/api.js` (+ screen wiring).
