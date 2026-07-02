# Batch triage — cut LLM calls per host

Date: 2026-07-02
Status: approved (brainstorm), pending implementation plan

## Problem

Triage dispatches one LLM call per host (`agent/orchestrator.py:411-430`,
`agent/triage.py::run_triage`). On tiktok.com's 692 core hosts that's 692
separate calls — even after the 2026-07-02 triage-cost fix (8→3 turns, 2-request
cap) this is still 692 round-trips, most against low-signal hosts that end up
with only deterministic (tech-based) signals anyway. Grouping hosts into a
single LLM call per batch cuts call count ~10x with no loss of per-host
tracking, at the cost of dropping triage's live Burp probing (confirmed
acceptable — the hunt phase still does real probing on promising leads).

## Decisions made during brainstorming

1. **No probing in batch triage.** The batched call analyzes N hosts'
   fingerprints (tech, CVEs, sector hints) only — no live HTTP requests. Real
   probing happens later, in `hunt`, on whichever classes triage flagged.
2. **Batch size: 10 hosts per LLM call.** 692 core hosts → ~70 calls (was
   692). Confirmed manageable prompt size given a fingerprint block is
   compact (tech list + CVE matches + JS endpoint count).
3. **Fallback on missing/malformed reply:** any host absent from the batch's
   JSON reply (or a total parse failure for the whole batch) falls back to
   deterministic-signals-only for that host — identical to today's tolerate-
   bad-reply behavior in `run_triage`, just scoped per-host within a batch.
4. **Telemetry:** the batch's LLM call is emitted once (`type: "llm_call"`,
   `host: None`, carries the real `input_tokens`/`output_tokens`/`cost_usd`
   and the full per-turn `thoughts`, per the 2026-07-02 reasoning-visibility
   work) — this is the one place cost is counted, so nothing double-counts.
   Additionally, one lightweight **new event type, `triage_batch`**, is
   emitted **once per host in the chunk** (`host: <that host>`,
   `parent: <the llm_call's event id>`), carrying `batch_hosts` (the full
   list of hosts in this batch) and a copy of the same `thoughts` — so every
   host's Flow lane / Map filter still shows something for its triage step,
   clearly labeled as a group decision rather than a single-target call, and
   linked back to the cost-bearing event via `parent`.
   This is a deliberate, scoped exception to "no new event type" (established
   in the 2026-07-02 reasoning-visibility spec for the single-host llm_call
   case) — a genuine one-to-many fan-out can't be expressed by reusing
   `llm_call` without either double-counting cost (if emitted once per host
   with full numbers) or losing per-host dashboard visibility (if emitted
   only once with `host: None`).

## Design

### Backend

**New persona: `agent/roles/triage_batch.md`**

Adapted from `agent/roles/triage.md` — same impact-first mindset and
tech→class reading table, but explicitly: analyzes MULTIPLE hosts in one
pass, from fingerprint data only (NO live requests — no Burp/shell tool use
expected), and returns one JSON array keyed by host:

```json
[
  {"host": "api.example.com",
   "suspected": [
     {"vuln_class": "ssrf", "signal": "...", "confidence": 0.7, "evidence": "..."}
   ]},
  {"host": "cdn.example.com", "suspected": []}
]
```

Every host in the batch MUST appear in the array, even with an empty
`suspected` list (that fine-grained instruction reduces — but per Decision 3
does not eliminate — reliance on the fallback path).

**`agent/triage.py`: new `run_triage_batch`**

```python
def run_triage_batch(hosts: list[dict], *, in_scope: list[str], provider,
                     model: str = DEFAULT_MODEL, context_text: str = "") -> dict[str, list[dict]]:
    """hosts: [{"host": str, "fp": dict, "cve_leads": str}, ...], len <= TRIAGE_BATCH_SIZE.
    Returns {host: merged_suspected_list} for every host in the input, in order."""
    det_by_host: dict[str, list[dict]] = {}
    sector_by_host: dict[str, dict | None] = {}
    for item in hosts:
        det_by_host[item["host"]] = deterministic_signals(item["fp"])
        hits = [h for h in detect_sector(item["fp"], f"{context_text} {item['host']}")
                if h["confidence"] >= SECTOR_MIN_CONFIDENCE]
        sector_by_host[item["host"]] = hits[0] if hits else None

    body = _batch_body(hosts, det_by_host, sector_by_host)
    res = run_agent("triage_batch", body, in_scope, provider=provider,
                    model=model, max_turns=TRIAGE_BATCH_MAX_TURNS)
    raw = res["data"] if isinstance(res["data"], list) else []
    agent_by_host = {
        row.get("host"): row.get("suspected", [])
        for row in raw if isinstance(row, dict) and row.get("host")
    }

    out: dict[str, list[dict]] = {}
    for item in hosts:
        h = item["host"]
        merged = merge_suspected(det_by_host[h], agent_by_host.get(h, []))
        sector = sector_by_host[h]
        if sector:
            merged.append({"vuln_class": "sector-intel", "signal": sector["sector"],
                           "confidence": sector["confidence"], "evidence": sector["evidence"]})
        out[h] = merged
    return out
```

`_batch_body(hosts, det_by_host, sector_by_host)` builds one prompt: a header
explaining the batch/no-probing contract, then one block per host (host name,
FINGERPRINT, DETERMINISTIC SIGNALS, SECTOR line if present, CVE leads if
present — same per-host fields `_body()` already emits today, just repeated
per host in one prompt instead of one call per host).

`run_triage` (single-host) stays in `agent/triage.py`, untouched — used
nowhere after this change lands, but not deleted (YAGNI cuts toward not
introducing a deletion the plan doesn't need to make; if the implementer
finds it now fully dead code with no remaining caller, removing it is fine
and should be called out, not silently done).

**`agent/config.py`:**
```python
TRIAGE_BATCH_SIZE = 10          # hosts per triage LLM call (was 1 per host)
TRIAGE_BATCH_MAX_TURNS = 2      # single-shot text analysis; +1 turn margin in
                                  # case the model attempts a stray tool call
                                  # despite the no-probing instruction
```

**`agent/orchestrator.py` triage phase (`agent/orchestrator.py:400-430`)** —
replace the per-host loop with per-batch:

```python
if "triage" in phases:
    _set_phase("triage")
    eligible = [sub for sub in apex.state["subdomains"]
                if apex.subdomain(sub["host"]).state.get("fingerprint")]

    def _triage_score(sub):
        return _host_signal_score(apex.subdomain(sub["host"]).state.get("fingerprint", {}))

    ranked = sorted(eligible, key=_triage_score, reverse=True)
    sonnet_hosts = {s["host"] for s in ranked[:TRIAGE_SONNET_CAP]}

    for i in range(0, len(ranked), TRIAGE_BATCH_SIZE):
        chunk = ranked[i:i + TRIAGE_BATCH_SIZE]
        batch_items = []
        for sub in chunk:
            sd = apex.subdomain(sub["host"])
            fp = sd.state.get("fingerprint", {})
            context_cves = cve_match_mod.match_cves(fp)
            sd.state["context_cves"] = context_cves
            batch_items.append({"host": sub["host"], "fp": fp,
                                "cve_leads": _format_cve_leads(context_cves)})
        batch_score = max((_triage_score(sub) for sub in chunk), default=0)
        in_top = any(item["host"] in sonnet_hosts for item in batch_items)
        batch_model = triage_model_for(signal_score=batch_score, in_top=in_top, override=model)

        elog.note_position(host=None)   # cross-host batch — no single "current host"
        results = triage_mod.run_triage_batch(
            batch_items, in_scope=in_scope, provider=provider,
            model=batch_model, context_text=context_text)

        batch_hosts = [item["host"] for item in batch_items]
        llm_call_id = elog.last_llm_call_id()   # see note below
        for sub in chunk:
            sd = apex.subdomain(sub["host"])
            suspected = results.get(sub["host"], [])
            sd.set_suspected(suspected)
            elog.emit("triage_batch", host=sub["host"], phase="triage",
                      parent=llm_call_id,
                      detail={"batch_hosts": batch_hosts, "model": batch_model,
                              "suspected_count": len(suspected)})
            print(f"triage {sub['host']}: model={batch_model} suspected="
                  f"{[(s['vuln_class'], s['confidence']) for s in suspected]}")
```

`elog.last_llm_call_id()` — **new small helper on `EventLog`** returning the
`id` of the most recently emitted `llm_call` event (or `None` if none yet),
so the orchestrator can link each `triage_batch` marker back to the real
cost-bearing event via `parent` without `run_triage_batch` needing to reach
into the event log itself (keeps `triage.py` event-log-agnostic, matching
its current design — it has no `elog` parameter today and shouldn't gain
one just for this).

### Frontend (dashboard)

- `dashboard/frontend/src/components/nodes/NodeCard.jsx`: add
  `triage_batch: { ring: 'border-amber-600', dot: 'bg-amber-500' }` to
  `NODE_STYLE`, and a `semanticLabel` case:
  `case 'triage_batch': return `Group triage (${(d.batch_hosts||[]).length} hosts)``.
  (`MapView.jsx`'s type-toggle row derives from `Object.keys(NODE_STYLE)`
  automatically — no separate change needed there.)
- `dashboard/frontend/src/flow/storyline.js`: add `'triage_batch'` to the
  `ROLLUP` set so it collapses into the enclosing triage phase card exactly
  like `llm_call` does today, instead of becoming its own spine card.
- `dashboard/frontend/src/explain.js`: add a `case 'triage_batch':` (both in
  the rollup-scan block and the direct-node switch, mirroring the existing
  `llm_call` handling) that pushes:
  - a `lines[]` entry: `Group triage: ${batch_hosts.length} hosts (${batch_hosts.join(', ')})`
  - the same `pushThoughts(d, lines, quotes)` call already used for `llm_call`
    (the `thoughts` field has the identical shape, so this is a direct reuse,
    not a new helper).
- `agent/graph.py::_label()`: add a case so a `triage_batch` node's default
  label (used by the Map view before a card is even clicked) is
  `f"group triage ({len(d.get('batch_hosts', []))} hosts)"` instead of the
  generic fallback (`t or "event"` → literally `"triage_batch"`).
- No backend endpoint changes — `build_graph()` already turns any event type
  into a node generically (confirmed: `_label()` is the only type-specific
  branch; node creation, host-containment edges, and parent-causal edges are
  all type-agnostic), and `cost_report.py`'s `cost_by_host` already has a
  `key or "—"` fallback bucket for `host: None` events (confirmed by
  reading `agent/cost_report.py:24-25` — no change needed there either).

## Testing

- `agent/tests/test_triage.py`: new tests for `run_triage_batch` — merges
  per-host deterministic + agent signals correctly across a 2-3 host batch;
  a host missing from the agent's JSON reply falls back to deterministic-only;
  a totally malformed reply falls back to deterministic-only for every host
  in the batch; sector-intel advisory still appended per-host.
- `agent/tests/test_config.py`: `TRIAGE_BATCH_SIZE == 10`,
  `TRIAGE_BATCH_MAX_TURNS == 2`.
- `agent/tests/test_telemetry.py`: `EventLog.last_llm_call_id()` returns
  `None` before any `llm_call`, then the correct id after one is emitted,
  unaffected by other event types emitted in between.
- `agent/tests/test_orchestrator_phases.py`: existing triage-phase tests
  (`test_fingerprint_and_triage_populate_state`,
  `test_triage_no_signal_host_uses_cheap_tier`, etc.) rewritten for the
  batched loop — assert hosts are chunked into groups of
  `TRIAGE_BATCH_SIZE`, the batch model reflects `in_top`/signal-score policy
  correctly when the top-N hosts split across a chunk boundary, and each
  host in a chunk gets a `triage_batch` event with the right `parent`.
- `dashboard/frontend/src/explain.test.js`: a `triage_batch` node/card
  renders the host-list line and reuses `pushThoughts` correctly.
- `dashboard/frontend/src/flow/storyline.test.js`: a `triage_batch`
  sub-event rolls up into the phase card like `llm_call` does.

## Out of scope

- Not fixing the `tools_on` gap in `DeepSeekProvider` (schemas are always
  sent regardless of the flag) — relying on prompt instruction +
  `TRIAGE_BATCH_MAX_TURNS=2` as the safety net instead. Documented as a
  separate, pre-existing, cross-cutting concern (see 2026-07-02
  triage-cost-and-reasoning-visibility spec review notes).
- Not touching `cve_analyst`, `hunt`, `validate`, or `report` phases — those
  stay per-host, unaffected.
- Not deleting `run_triage` unless the implementer confirms it truly has
  zero remaining callers after this change (call this out explicitly in the
  task report either way).
