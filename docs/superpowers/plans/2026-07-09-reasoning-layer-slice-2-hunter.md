# Reasoning Layer — Slice 2 (Retrieval-First Hunter) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the hunter into a retrieval-first agent — drop the `probe_memory[-10]` + raw `intel` dumps from its prompt, wire the Slice-1 memory into the live `run()` so the hunter can *pull* (`mcp__memory__recall` + `mcp__rag__rag_search`), and close the write-back loop so every probe/candidate/kill becomes recall for the next lead.

**Architecture:** Five surgical changes to the live hunt path. `run()` mints a `RunContext`, exports `AMATERASU_RUN_ID`, and builds a run-scoped `MemoryStore` + `MemoryWriter` (injectable, fail-safe). After each hunt lead closes, a position-tracked drainer ingests new `events.jsonl` records into RunMemory (write-back). The deterministic analyst step is KEPT — but instead of dumping its ranked hits into the prompt, they are ingested into RunMemory so the hunter pulls them on demand (reconciles pull-first with "deterministic wherever possible"). `_hunt_body` becomes a minimal briefing (seed + carry slot + pull directive + tool surface; NO dumps). `mcp__memory__recall` is granted to the hunt tool surface. The senior/consult layer, consult_shadow, scope gate, and `--mock` all stay intact.

**Tech Stack:** Python 3, the Slice-1 `agent/memory/` package (`RunContext`, `MemoryStore`, `MemoryWriter`, `recall`), `amaterasu.agent.telemetry` (`EventLog`, `parse_events`), the DeepSeek `McpBridge` (already auto-discovers registered MCP servers), `pytest`.

## Global Constraints

- **Package rooting:** imports are `amaterasu.<sub>`. Tests run from INSIDE the repo (`cd amaterasu && python3 -m pytest agent/tests`); `conftest.py` roots imports — no `PYTHONPATH`.
- **`--mock` MUST still run the whole pipeline offline.** Every new dependency (memory store/writer) is injectable and defaults to a real instance only on the live path; the mock/test path injects a fake or disables it.
- **Fail-safe (spec §6):** absent/broken memory (no chromadb, no embedder, corrupt store) → the hunt continues exactly as today, never crashes. Memory is additive, never load-bearing for the hunt to run.
- **Determinism preserved:** the analyst RAG step stays deterministic code; ingestion + drain are deterministic (zero LLM). The only LLM is the hunter itself (unchanged).
- **Do NOT touch** the senior/consult path (`_run_consult`), `consult_shadow`/`ShadowRunner`, the scope gate, or `replay`/`diff`. Their behavior is unchanged by this slice.
- **Do NOT expand `chrome` usage.** `mcp__chrome__*` already exists in `DEFAULT_ALLOWED` (pre-Slice-2, SP3); leave it exactly as-is. The new briefing must NOT instruct the hunter to use chrome (real-IP-leak risk; separate fix in flight).
- **`AMATERASU_RUN_ID` must be exported BEFORE the provider's MCP bridge spawns** the memory server (the server reads it from env, like `AMATERASU_APEX_DIR`).
- **Env-var name is exactly `AMATERASU_RUN_ID`** (matches `agent/mcp/memory_mcp_server.py` `_stores()`).
- **The Strategist / TargetTheory / briefing-from-theory is Slice 3 — NOT this slice.** The briefing here carries the triage seed + carry, not a theory. Do not build the Strategist.
- **Recall tool name is `mcp__memory__recall`; RAG tool is `mcp__rag__rag_search`** (spec §4.2's `intel_search` is an alias we are NOT adding — use the real name).

---

### Task 1: Wire run-scoped memory into `run()`

**Files:**
- Modify: `agent/orchestrator.py` — the `run()` setup block (around lines 406-420, after `AMATERASU_APEX_DIR` is set) + the `run()` signature (add an injectable `memory_writer` param).
- Create: `agent/memory/live.py` — a small factory `build_run_memory(apex_dir, run_id) -> (MemoryStore, MemoryWriter)` that is fail-safe.
- Test: `agent/tests/test_memory_live_wiring.py`

**Interfaces:**
- Consumes: `amaterasu.agent.memory.run_context.RunContext.begin(apex_dir, *, resume) -> RunContext` (`.run_id`, `.run_memory_dir`); `amaterasu.agent.memory.store.MemoryStore(path, name, *, embedder=None, client=None)`; `amaterasu.agent.memory.writer.MemoryWriter(store)`; config `RUN_MEMORY_COLLECTION`.
- Produces:
  - `build_run_memory(apex_dir, run_id) -> tuple` — returns `(MemoryStore, MemoryWriter)` for `<apex_dir>/<run_id>/run-memory/chroma`, collection `RUN_MEMORY_COLLECTION`. Never raises; on any construction error returns `(None, None)`.
  - `run(...)` gains keyword param `memory_writer=None`. When `None` (live path), `run()` mints a `RunContext`, exports `os.environ["AMATERASU_RUN_ID"]`, and calls `build_run_memory(...)` to get the live writer. When a caller injects `memory_writer` (tests/`--mock`), `run()` uses it verbatim and still exports `AMATERASU_RUN_ID` from a minted `RunContext`. The writer is stored as a local the hunt loop can reach (Tasks 2 & 3).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_memory_live_wiring.py
import os
from pathlib import Path

from amaterasu.agent.memory.live import build_run_memory


def test_build_run_memory_returns_store_and_writer(tmp_path):
    store, writer = build_run_memory(tmp_path, "run-0003")
    assert store is not None and writer is not None
    # store path is the run-scoped run-memory chroma dir
    assert Path(store.path) == tmp_path / "run-0003" / "run-memory" / "chroma"
    # writer wraps that store
    assert writer.store is store


def test_build_run_memory_failsafe(monkeypatch, tmp_path):
    # Force MemoryStore construction to blow up → (None, None), never raise.
    import amaterasu.agent.memory.live as live

    def boom(*a, **k):
        raise RuntimeError("no chroma")
    monkeypatch.setattr(live, "MemoryStore", boom)
    assert build_run_memory(tmp_path, "run-0003") == (None, None)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_live_wiring.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.memory.live`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/memory/live.py
"""Live-path factory: build the run-scoped RunMemory store + writer for the
orchestrator. Fail-safe — a missing embedder / chroma / bad path yields
(None, None) so the hunt runs exactly as before (spec §6)."""
from __future__ import annotations

from pathlib import Path

from amaterasu.agent.config import RUN_MEMORY_COLLECTION, RUN_MEMORY_DIRNAME
from amaterasu.agent.memory.store import MemoryStore
from amaterasu.agent.memory.writer import MemoryWriter


def build_run_memory(apex_dir, run_id: str):
    """(MemoryStore, MemoryWriter) for <apex_dir>/<run_id>/run-memory/chroma,
    or (None, None) on any error."""
    try:
        path = Path(apex_dir) / run_id / RUN_MEMORY_DIRNAME / "chroma"
        store = MemoryStore(path, RUN_MEMORY_COLLECTION)
        return store, MemoryWriter(store)
    except Exception as exc:   # spec §6 — memory is never load-bearing
        print(f"memory live: build failed ({exc}) — hunt continues without memory")
        return None, None
```

Then edit `agent/orchestrator.py`. **(a)** add the import near the other memory-free imports at the top:

```python
from amaterasu.agent.memory.run_context import RunContext
from amaterasu.agent.memory.live import build_run_memory
```

**(b)** add `memory_writer=None` to the `run(...)` keyword parameters (alongside `event_log=None`, `vpn_check_fn=None`, `consult_shadow=None`).

**(c)** in the setup block, immediately AFTER the existing line
`os.environ["AMATERASU_APEX_DIR"] = str(apex.dir)  # replay-mcp loads AuthContexts from here`
insert:

```python
    # Slice-2: mint a run-id + export it so the memory MCP server (and the DeepSeek
    # bridge that spawns it) resolves this run's RunMemory. Then build the live
    # writer unless a caller injected one (tests / --mock). Fail-safe: (None,None)
    # → hunt runs exactly as before.
    run_ctx = RunContext.begin(apex.dir, resume=apex.state.get("phase") not in (None, "init"))
    os.environ["AMATERASU_RUN_ID"] = run_ctx.run_id
    run_store = None
    if memory_writer is None:
        run_store, memory_writer = build_run_memory(apex.dir, run_ctx.run_id)
    elog.emit("run_memory", detail={"run_id": run_ctx.run_id,
                                    "enabled": memory_writer is not None})
```

(`memory_writer` is now a local the hunt loop reaches in Tasks 2 & 3. `run_store` is unused for now but kept for symmetry / future direct queries — if a reviewer flags it as unused, delete the `run_store = None` / assignment and keep only `_, memory_writer = ...`.)

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_live_wiring.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Run the orchestrator suite + a --mock smoke to prove nothing regressed**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all — the new param defaults keep every existing call working)

- [ ] **Step 6: Commit**

```bash
git add agent/memory/live.py agent/orchestrator.py agent/tests/test_memory_live_wiring.py
git commit -m "feat(memory): run() mints run-id, exports AMATERASU_RUN_ID, builds live RunMemory writer (reasoning slice-2 t1)"
```

---

### Task 2: Boundary write-back — drain new events into RunMemory after each lead

**Files:**
- Modify: `agent/orchestrator.py` — the hunt loop, right after a lead closes (after `sd.mark_tested(key)` / verdict handling around line 747-760).
- Create: `agent/memory/drain.py` — a position-tracked `EventDrain`.
- Test: `agent/tests/test_memory_drain.py`

**Interfaces:**
- Consumes: `amaterasu.agent.telemetry.parse_events(path) -> list[dict]`; `MemoryWriter.ingest_events(events) -> int` (Slice 1).
- Produces:
  - `class EventDrain(writer, events_path)` with `.drain() -> int` — reads `events.jsonl`, ingests only records past the last drained index, advances the index, returns count ingested. Fail-safe: `writer is None` → 0; any error → 0, never raises. Idempotent (Slice-1 dedup makes re-ingest safe; the index just avoids rework).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_memory_drain.py
import json

from amaterasu.agent.memory.drain import EventDrain


class _CollectWriter:
    def __init__(self):
        self.seen = []
    def ingest_events(self, events):
        self.seen.extend(events)
        return len(events)


def _write_events(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def test_drain_ingests_only_new_events(tmp_path):
    p = tmp_path / "events.jsonl"
    _write_events(p, [{"id": "e0", "type": "consult", "detail": {"reason": "x"}}])
    w = _CollectWriter()
    d = EventDrain(w, p)
    assert d.drain() == 1
    # append one more; only the new one is ingested on the next drain
    _write_events(p, [{"id": "e0", "type": "consult", "detail": {"reason": "x"}},
                      {"id": "e1", "type": "hunt_verdict", "detail": {"outcome": "killed"}}])
    assert d.drain() == 1
    assert [e["id"] for e in w.seen] == ["e0", "e1"]


def test_drain_none_writer_is_zero(tmp_path):
    p = tmp_path / "events.jsonl"
    _write_events(p, [{"id": "e0", "type": "consult", "detail": {}}])
    assert EventDrain(None, p).drain() == 0


def test_drain_missing_file_is_zero(tmp_path):
    assert EventDrain(_CollectWriter(), tmp_path / "nope.jsonl").drain() == 0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_drain.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.memory.drain`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/memory/drain.py
"""Position-tracked write-back: ingest new events.jsonl records into RunMemory at
each hunt-lead boundary (spec §4.5). Idempotent (Slice-1 dedup) — the index only
avoids re-work. Fail-safe: no writer / any error → 0, never raises."""
from __future__ import annotations

from pathlib import Path

from amaterasu.agent.telemetry import parse_events


class EventDrain:
    def __init__(self, writer, events_path):
        self.writer = writer
        self.events_path = Path(events_path)
        self._pos = 0

    def drain(self) -> int:
        if self.writer is None:
            return 0
        try:
            events = parse_events(self.events_path)
            fresh = events[self._pos:]
            if not fresh:
                return 0
            n = self.writer.ingest_events(fresh)
            self._pos = len(events)
            return n
        except Exception as exc:
            print(f"memory drain: failed ({exc}) — skipped")
            return 0
```

Then edit `agent/orchestrator.py`:

**(a)** just after the `memory_writer` setup added in Task 1, construct the drain:

```python
    from amaterasu.agent.memory.drain import EventDrain
    mem_drain = EventDrain(memory_writer, apex.dir / "events.jsonl")
```

**(b)** in the hunt loop, after the lead's verdict is handled and `sd.mark_tested(key)` has run (i.e. once per closed lead), add:

```python
            mem_drain.drain()   # write-back: this lead's probes/candidates/kills → RunMemory
```

Place it at the end of the per-lead body so every closed lead (killed, capped, or confirmed) feeds memory.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_drain.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Full suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all)

- [ ] **Step 6: Commit**

```bash
git add agent/memory/drain.py agent/orchestrator.py agent/tests/test_memory_drain.py
git commit -m "feat(memory): boundary write-back — drain new events into RunMemory per closed lead (reasoning slice-2 t2)"
```

---

### Task 3: Analyst hits → RunMemory (deterministic ranking preserved, pulled not pushed)

**Files:**
- Modify: `agent/orchestrator.py` — the analyst sub-step in the hunt loop (around lines 706-715, where `fresh_intel` is computed and `apex.add_intel` is called).
- Create: `agent/memory/intel_ingest.py` — `intel_records(host, vuln_class, intel) -> list[MemoryRecord]`.
- Test: `agent/tests/test_memory_intel_ingest.py`

**Interfaces:**
- Consumes: `amaterasu.agent.memory.record.MemoryRecord`.
- Produces:
  - `intel_records(host: str, vuln_class: str, intel: list[dict]) -> list[MemoryRecord]` — one record per intel hit, `kind="intel"`, `claim` = the hit's ref/cve/title, `text` = a compact serialization of the hit. Deterministic, no LLM. Tolerates missing keys.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_memory_intel_ingest.py
from amaterasu.agent.memory.intel_ingest import intel_records


def test_intel_records_one_per_hit():
    intel = [{"cve": "CVE-2024-1", "title": "Next.js SSRF", "source": "watchstack"},
             {"ref": "writeup-42", "title": "image-proxy bypass"}]
    recs = intel_records("app.x.com", "ssrf", intel)
    assert len(recs) == 2
    assert all(r.kind == "intel" and r.host == "app.x.com" for r in recs)
    assert recs[0].claim == "CVE-2024-1"          # cve preferred as the claim
    assert recs[1].claim == "writeup-42"          # ref when no cve


def test_intel_records_tolerates_sparse_hit():
    recs = intel_records("h", "idor", [{"title": "only a title"}])
    assert len(recs) == 1
    assert recs[0].claim == "only a title"        # falls back to title
    assert recs[0].kind == "intel"


def test_intel_records_empty():
    assert intel_records("h", "idor", []) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_intel_ingest.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.memory.intel_ingest`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/memory/intel_ingest.py
"""Deterministic: analyst RAG hits → RunMemory records so the hunter PULLS them
via recall instead of receiving a prompt dump (spec §4). The analyst ranking is
preserved (still runs); only its delivery changes from push to pull."""
from __future__ import annotations

import json

from amaterasu.agent.memory.record import MemoryRecord


def _claim(hit: dict) -> str:
    for k in ("cve", "ref", "title", "skill", "source"):
        v = hit.get(k)
        if v:
            return str(v)
    return "intel"


def intel_records(host: str, vuln_class: str, intel: list[dict]) -> list[MemoryRecord]:
    out = []
    for hit in intel or []:
        if not isinstance(hit, dict):
            continue
        out.append(MemoryRecord(
            host=host or "", vuln_class=vuln_class or "", kind="intel",
            claim=_claim(hit), text=json.dumps(hit, default=str, sort_keys=True)[:800],
            ts=""))
    return out
```

Then edit `agent/orchestrator.py` in the analyst sub-step. After the existing loop that does `for intel in fresh_intel: apex.add_intel(intel)` (around line 714-715), add:

```python
            if memory_writer is not None and fresh_intel:
                from amaterasu.agent.memory.intel_ingest import intel_records
                memory_writer.store.add(
                    intel_records(sub["host"], item.get("vuln_class", ""), fresh_intel))
```

(This runs once per (host, vuln_class) analyst step; the analyst cache already prevents recomputation, and Slice-1 dedup makes a repeat `add` idempotent.)

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_intel_ingest.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Full suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all)

- [ ] **Step 6: Commit**

```bash
git add agent/memory/intel_ingest.py agent/orchestrator.py agent/tests/test_memory_intel_ingest.py
git commit -m "feat(memory): analyst hits ingested into RunMemory (pull-not-push, ranking preserved) (reasoning slice-2 t3)"
```

---

### Task 4: Retrieval-first `_hunt_body` — drop the dumps, add the pull directive

**Files:**
- Modify: `agent/orchestrator.py` — `_hunt_body` (lines 59-113) and its single call site in the hunt loop (lines 734-739).
- Test: `agent/tests/test_hunt_body_retrieval.py`

**Interfaces:**
- Consumes: nothing new.
- Produces: `_hunt_body` keeps its signature but **stops emitting** the `probe_memory` block and the inline `Intel: {intel}` dump; it gains a pull directive. The `probe_memory` and `intel` parameters remain in the signature (call sites unchanged) but `intel` is no longer interpolated and `probe_memory` is no longer rendered — they become accepted-but-unused (keeps Task-1/2/3 call sites and `_hunt_body_with_advice` compiling without a wider refactor this slice).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_hunt_body_retrieval.py
from amaterasu.agent.orchestrator import _hunt_body


def _item():
    return {"vuln_class": "ssrf", "url": "https://app.x.com/img", "param": "url",
            "seed": {"vuln_class": "ssrf", "signal": "image proxy", "evidence": "?url="}}


def test_no_probe_memory_dump():
    body = _hunt_body(_item(), [{"cve": "CVE-2024-1"}],
                      probe_memory=[{"param": "url", "vuln_class": "ssrf",
                                     "observed": "reflected", "verdict": "weak"}])
    assert "ALREADY PROBED ON THIS HOST" not in body
    assert "reflected" not in body            # the probe_memory content is gone


def test_no_raw_intel_dump():
    body = _hunt_body(_item(), [{"cve": "CVE-2024-1", "title": "secret-intel-marker"}])
    assert "secret-intel-marker" not in body  # intel is pulled, not dumped
    assert "Intel:" not in body


def test_pull_directive_and_carry_present():
    body = _hunt_body(_item(), [], carry="tried ?url=http://169.254.169.254, 403")
    assert "mcp__memory__recall" in body      # recall tool named
    assert "mcp__rag__rag_search" in body     # rag tool named (real name)
    assert "PRIOR PROGRESS" in body           # carry slot retained (crash-resume)
    assert "tried ?url=" in body


def test_seed_still_present():
    body = _hunt_body(_item(), [])
    assert "TRIAGE LEAD" in body              # the deterministic seed still guides
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_hunt_body_retrieval.py -v`
Expected: FAIL — `test_no_probe_memory_dump` / `test_no_raw_intel_dump` fail (dumps still present), `test_pull_directive_and_carry_present` fails (no recall/rag mention)

- [ ] **Step 3: Write minimal implementation**

Replace the body of `_hunt_body` (lines 59-113) with this. Keep the exact signature:

```python
def _hunt_body(item: dict, intel: list[dict], *, carry: str | None = None,
               allow_continue: bool = False, probe_memory: list[dict] | None = None,
               session: dict | None = None) -> str:
    # Retrieval-first (spec §4): no probe_memory dump, no raw intel dump. The
    # hunter PULLS what it needs. `intel`/`probe_memory` are accepted for call-site
    # compatibility but no longer rendered — analyst hits + prior probes are in
    # RunMemory, reachable via mcp__memory__recall.
    session_block = _session_context_block(session)
    seed = item.get("seed")
    seed_line = ""
    if seed:
        seed_line = (f"TRIAGE LEAD (start here): class={seed.get('vuln_class')} "
                     f"signal={seed.get('signal')!r} evidence={seed.get('evidence')!r}. ")
    carry_line = ""
    if carry:
        carry_line = (f"PRIOR PROGRESS (your own carry-forward from the last session) "
                      f"— continue from here, do not restart: {carry} ")
    continue_line = ""
    if allow_continue:
        continue_line = (
            "If you are making progress but need more turns (not stuck — just not "
            "done), you may instead return a JSON object "
            '{"status":"continue","carry_forward":"<concise: what you confirmed, '
            'what you ruled out, the exact next request to try>"} and you will '
            "resume with a fresh turn budget. ")
    pull_line = (
        "# PULL, don't wait to be told: before you craft a payload, ASK your memory "
        "and the knowledge base.\n"
        "- mcp__memory__recall(\"<param/host/class you're about to test>\") — did a "
        "prior lead already probe this? what died here? (a `stale` hit is from an "
        "older run — re-check, don't trust blindly)\n"
        "- mcp__rag__rag_search(\"<tech + vuln_class + context>\") — which CVEs / "
        "writeups apply here? build the payload FROM the hit, then validate.\n")
    return (session_block +
            f"Hunt {item.get('vuln_class')} at {item.get('url')} "
            f"(param={item.get('param')}). {seed_line}{carry_line}"
            + pull_line +
            "Send all requests via mcp__burp and read the full response. "
            "Return a JSON array of candidate findings, each with "
            "vuln_class, url, poc, proof_note, AND the exact request you sent + the "
            "response you got (fields `request`, `response`) — a confirmed impact-class "
            "finding without an attached response cannot be verified. "
            "You also have the curated arsenal via MCP: mcp__arsenal__arsenal_"
            "<tool> (nuclei, dalfox, ffuf, katana, arjun, interactsh-client, "
            "response-differ, byp4xx, jwt_tool, linkfinder, xsstrike, sspp-probe, "
            "cspt-finder, and sqlmap). Drive one to CONFIRM or EXPAND a specific "
            "lead instead of hand-crafting every request. Aggressive tools "
            "(sqlmap) need a `justification` arg and run enumeration-safe — "
            "destructive flags are refused. When a tool's output IS your proof "
            "(a nuclei match, an interactsh callback, a response-differ diff, an "
            "sqlmap injectable confirmation), attach that output as the finding's "
            "`response`, put the observed marker in `proof_note`, and name the "
            "tool in `evidence_tool`. "
            "When you are certain a lead is dead, return "
            '{"status":"killed","kill_reason":"<why>"} instead of a weak guess. '
            f"{continue_line}"
            "If you get stuck WITH real evidence (a concrete signal + what you tried), "
            "you may instead return a consult request object (see your persona) to ask "
            "the senior specialist for help.")
```

The call site (lines 734-739) is unchanged — it still passes `fresh_intel` and `probe_memory=host_mem`; those args are now accepted-but-unrendered. Leave the call site as-is.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_hunt_body_retrieval.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Run the full suite (catch any test that asserted the OLD dump text)**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS. If a pre-existing test asserted the old `ALREADY PROBED` / `Intel:` dump text, update THAT test to the retrieval-first expectation (the dump is intentionally gone) and note it in the report.

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_hunt_body_retrieval.py
git commit -m "feat(hunt): retrieval-first _hunt_body — drop probe_memory/intel dumps, add recall+rag pull directive (reasoning slice-2 t4)"
```

---

### Task 5: Grant `mcp__memory__recall` to the hunt tool surface

**Files:**
- Modify: `agent/provider.py` — add `"mcp__memory__recall"` to `DEFAULT_ALLOWED` (line 37 area, next to `mcp__rag__rag_search`).
- Modify: `agent/roles/hunt.md` — one line noting recall is available (so the persona knows to pull).
- Test: `agent/tests/test_provider_mcp.py` (extend an existing assertion) OR a new focused assertion in `agent/tests/test_memory_mcp.py`.

**Interfaces:**
- Consumes: nothing new. `DEFAULT_ALLOWED` is honored by BOTH provider paths (`ClaudeCodeProvider` via `--allowedTools`; DeepSeek `ToolExecutor(allowed=...)`).
- Produces: `mcp__memory__recall` present in `DEFAULT_ALLOWED`.

- [ ] **Step 1: Write the failing test**

```python
# add to agent/tests/test_memory_mcp.py
def test_recall_granted_to_hunt_tools():
    from amaterasu.agent.provider import DEFAULT_ALLOWED
    assert "mcp__memory__recall" in DEFAULT_ALLOWED
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_mcp.py::test_recall_granted_to_hunt_tools -v`
Expected: FAIL — `assert 'mcp__memory__recall' in [...]`

- [ ] **Step 3: Write minimal implementation**

In `agent/provider.py`, change the `mcp__rag__rag_search` line in `DEFAULT_ALLOWED`:

```python
                   "mcp__rag__rag_search", "mcp__memory__recall",
                   "mcp__hackerone__*", "mcp__burp__*",
```

In `agent/roles/hunt.md`, add one line to the tool section (near the `mcp__burp` mention):

```markdown
- Pull before you probe: `mcp__memory__recall("<param/host/class>")` for what a
  prior lead already tried here (heed a `stale` flag), and `mcp__rag__rag_search`
  for CVEs/writeups that fit the tech. Build payloads from what you retrieve.
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_mcp.py -v`
Expected: PASS. If `agent/tests/test_provider_mcp.py` asserts the exact `DEFAULT_ALLOWED` contents/length, update that assertion to include `mcp__memory__recall` and note it in the report.

- [ ] **Step 5: Full suite + commit**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all)

```bash
git add agent/provider.py agent/roles/hunt.md agent/tests/test_memory_mcp.py
git commit -m "feat(hunt): grant mcp__memory__recall to hunt tool surface + persona pull note (reasoning slice-2 t5)"
```

---

## Self-Review

**Spec coverage (Slice 2 scope — §8 second bullet + §4):**
- Drop `probe_memory[-10]` + raw `intel` dumps → Task 4. ✓
- Minimal briefing (~15 lines) → Task 4 (`pull_line` + seed + carry). ✓
- self-question → retrieve → validate → act flow → Task 4 `pull_line` instructs recall + rag before payload. ✓
- Recall tool family (`mcp__memory__recall` + `mcp__rag__rag_search`) reachable → Task 5 grant; Task 1 exports `AMATERASU_RUN_ID` so recall resolves the live run. ✓
- Write-back (probe/candidate/kill → recall for next lead) → Task 2 boundary drain. ✓
- Token savings (dumps leave the prompt) → Task 4. ✓
- **Carry-forward slot retained** (the crash-resume gap from the §1.3 review) → Task 4 keeps `PRIOR PROGRESS`. ✓
- **Determinism preserved** (analyst still runs, ranking pulled not pushed) → Task 3. ✓
- **Deferred (noted):** the Strategist / TargetTheory / briefing-from-theory (Slice 3); senior migrating to pull (kept as-is this slice); TargetMemory distillation at run-end (Slice 3).

**Placeholder scan:** every step has real code + real test cases + exact edit anchors. No TBD.

**Type consistency:** `build_run_memory(apex_dir, run_id) -> (MemoryStore|None, MemoryWriter|None)` used in Task 1 and consumed by Tasks 2/3 via the `memory_writer` local; `EventDrain(writer, events_path).drain()->int` (Task 2); `intel_records(host, vuln_class, intel)->list[MemoryRecord]` (Task 3) fed to `memory_writer.store.add(...)` (matches Slice-1 `MemoryStore.add(records)`); `_hunt_body` signature unchanged (Task 4); `DEFAULT_ALLOWED` list (Task 5). `AMATERASU_RUN_ID` spelled identically in Task 1 and `memory_mcp_server._stores()`.

**Cross-cutting risks flagged for the implementer/reviewer:**
- Task 1 edits `run()` — the highest-blast-radius change. The `resume=` heuristic (`phase not in (None,"init")`) reuses an existing run-id on a resumed apex so RunMemory persists across resume; a fresh apex mints `run-0001`. If a pre-existing test drives `run()` and asserts on env or emits, it may see the new `run_memory` event — update those assertions, don't delete the event.
- Task 4 may break a pre-existing test that asserted the OLD dump text — that's expected; update it to the retrieval-first shape.
- Memory MCP server first `recall` call loads bge (~seconds); acceptable, cached after. It does NOT block `tools/list` (imports are lazy), so the DeepSeek bridge spawn stays fast.
