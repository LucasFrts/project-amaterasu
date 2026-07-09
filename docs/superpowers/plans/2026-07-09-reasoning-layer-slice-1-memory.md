# Reasoning Layer — Slice 1 (Memory) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the two-tier RAG memory (`RunMemory` + `TargetMemory`), the deterministic `MemoryWriter` that turns `events.jsonl` records into memory records, the `recall()` retrieval, and the `mcp__memory__recall` MCP server — all in isolation, without touching the hunter.

**Architecture:** A new `agent/memory/` package. Both memory tiers are the SAME `MemoryStore` class (a Chroma-collection wrapper mirroring `rag/store.py`) pointed at different dirs: `RunMemory` at `targets/<apex>/<run-id>/run-memory/`, `TargetMemory` at `targets/<apex>/memory/`. A `RunContext` mints the run-id (the primitive that does not exist today) deterministically and resumably. `MemoryWriter` maps event dicts → `MemoryRecord`s with zero LLM, deduping on a stable fingerprint. `recall()` merges both tiers, returns compact top-k, and flags `stale` when a durable hit predates an app-fingerprint change. The MCP server exposes `recall` over the existing env-passing pattern (`AMATERASU_APEX_DIR` + a new `AMATERASU_RUN_ID`). **Nothing in this slice is wired into `orchestrator.run()` or the hunter prompt** — that is Slice 2/3. Everything is exercised through injected stores/embedders and a synthetic events stream.

**Tech Stack:** Python 3, `chromadb` (PersistentClient, cosine HNSW), `sentence-transformers` bge-small (via existing `amaterasu.rag.embed.Embedder`), `pytest`. Reuses `amaterasu.agent.telemetry.parse_events`.

## Global Constraints

- **Package rooting:** every module imports as `amaterasu.<sub>`. Tests run from INSIDE the repo (`cd amaterasu && python3 -m pytest agent/tests`); `conftest.py` roots imports — no `PYTHONPATH`.
- **No LLM in ingestion.** `MemoryWriter` and `recall` are pure deterministic code. Zero provider calls.
- **Fail-safe like `ConsultLedger`:** corrupt/absent store or unreadable file → empty memory, never raise into a caller.
- **All external deps injectable** (embedder, Chroma client/collection, clock/run-id) so `--mock` and tests stay offline and deterministic.
- **No global (cross-target) memory.** Stores are per-apex (`TargetMemory`) and per-run (`RunMemory`) only. Never write outside `targets/<apex>/`.
- **Chroma metadata is scalars-only, no `None`** (mirror `rag/store.py:chunk_metadata`). Booleans/ints/floats/str only.
- **Do NOT wire into the hunter or `orchestrator.run()` in this slice.** No edit to `_hunt_body`. The MCP server is registered for discoverability; granting it to the hunt persona is Slice 2.
- **Do NOT touch `chrome` MCP or browser paths** (unrelated real-IP-leak risk).

---

### Task 1: config constants + `RunContext` (the run-id primitive)

**Files:**
- Modify: `agent/config.py` (append memory constants near `TARGETS_DIR`, line ~36)
- Create: `agent/memory/__init__.py`
- Create: `agent/memory/run_context.py`
- Test: `agent/tests/test_memory_run_context.py`

**Interfaces:**
- Consumes: `amaterasu.agent.config.TARGETS_DIR` (existing).
- Produces:
  - Constants: `RUN_MEMORY_DIRNAME = "run-memory"`, `TARGET_MEMORY_DIRNAME = "memory"`, `RUN_MEMORY_COLLECTION = "run_memory"`, `TARGET_MEMORY_COLLECTION = "target_memory"`, `RECALL_K = 6`, `MEMORY_STALE_DAYS = 30`.
  - `class RunContext` with:
    - `RunContext.begin(apex_dir: Path, *, resume: bool = False) -> "RunContext"` (classmethod) — mints or resumes a run-id, persisting `<apex_dir>/runs.json`.
    - attributes: `.apex_dir: Path`, `.run_id: str`, `.run_memory_dir: Path` (= `apex_dir/run_id/run-memory`), `.target_memory_dir: Path` (= `apex_dir/memory`).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_memory_run_context.py
import json
from pathlib import Path

from amaterasu.agent.memory.run_context import RunContext


def test_begin_mints_first_run_id(tmp_path):
    rc = RunContext.begin(tmp_path)
    assert rc.run_id == "run-0001"
    assert rc.run_memory_dir == tmp_path / "run-0001" / "run-memory"
    assert rc.target_memory_dir == tmp_path / "memory"
    assert json.loads((tmp_path / "runs.json").read_text())["counter"] == 1


def test_fresh_begin_increments_but_resume_reuses(tmp_path):
    first = RunContext.begin(tmp_path)                 # run-0001
    second = RunContext.begin(tmp_path)                # run-0002 (fresh)
    assert second.run_id == "run-0002"
    resumed = RunContext.begin(tmp_path, resume=True)  # reuse current
    assert resumed.run_id == "run-0002"


def test_corrupt_runs_json_recovers(tmp_path):
    (tmp_path / "runs.json").write_text("{ not json")
    rc = RunContext.begin(tmp_path)
    assert rc.run_id == "run-0001"   # corrupt marker → treated as no runs yet
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_run_context.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.memory.run_context`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/memory/__init__.py
"""Two-tier offensive-reasoning memory (RunMemory + TargetMemory)."""
```

```python
# agent/memory/run_context.py
"""RunContext: the run-id primitive the pipeline lacks today. A run-id is a
deterministic, resumable label so RunMemory can reset per fresh run while a
resumed run keeps its working memory. Persisted in <apex>/runs.json."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent.config import RUN_MEMORY_DIRNAME, TARGET_MEMORY_DIRNAME


def _load_runs(path: Path) -> dict:
    if not path.exists():
        return {"counter": 0, "current": None}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError
        return {"counter": int(data.get("counter", 0)),
                "current": data.get("current")}
    except (json.JSONDecodeError, OSError, ValueError, TypeError):
        return {"counter": 0, "current": None}   # corrupt marker → start fresh


class RunContext:
    def __init__(self, apex_dir: Path, run_id: str):
        self.apex_dir = Path(apex_dir)
        self.run_id = run_id
        self.run_memory_dir = self.apex_dir / run_id / RUN_MEMORY_DIRNAME
        self.target_memory_dir = self.apex_dir / TARGET_MEMORY_DIRNAME

    @classmethod
    def begin(cls, apex_dir: Path, *, resume: bool = False) -> "RunContext":
        apex_dir = Path(apex_dir)
        marker = apex_dir / "runs.json"
        runs = _load_runs(marker)
        if resume and runs["current"]:
            return cls(apex_dir, runs["current"])
        counter = runs["counter"] + 1
        run_id = f"run-{counter:04d}"
        apex_dir.mkdir(parents=True, exist_ok=True)
        tmp = marker.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({"counter": counter, "current": run_id}),
                       encoding="utf-8")
        tmp.replace(marker)
        return cls(apex_dir, run_id)
```

Append to `agent/config.py` (after the `TARGETS_DIR = _PKG / "targets"` line):

```python
# --- Reasoning-layer memory (Slice 1) ---
RUN_MEMORY_DIRNAME = "run-memory"
TARGET_MEMORY_DIRNAME = "memory"
RUN_MEMORY_COLLECTION = "run_memory"
TARGET_MEMORY_COLLECTION = "target_memory"
RECALL_K = 6                  # top-k returned by a recall
MEMORY_STALE_DAYS = 30        # a TargetMemory hit older than this may be flagged stale
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_run_context.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/config.py agent/memory/__init__.py agent/memory/run_context.py agent/tests/test_memory_run_context.py
git commit -m "feat(memory): RunContext run-id primitive + memory config constants (reasoning slice-1 t1)"
```

---

### Task 2: `MemoryRecord` (dataclass + fingerprint + Chroma round-trip)

**Files:**
- Create: `agent/memory/record.py`
- Test: `agent/tests/test_memory_record.py`

**Interfaces:**
- Consumes: nothing from prior tasks.
- Produces:
  - `@dataclass MemoryRecord` with fields: `host: str`, `vuln_class: str`, `kind: str`, `claim: str`, `text: str`, `ts: str`, `app_fingerprint: str = ""`, `source_event_id: str = ""`.
  - `MemoryRecord.fingerprint(self) -> str` — sha256 hex over `host|vuln_class|claim` (lowercased, stripped). The Chroma id, so upsert dedups.
  - `MemoryRecord.to_metadata(self) -> dict` — scalars-only, no `None`.
  - `MemoryRecord.from_hit(document: str, meta: dict, distance: float) -> dict` — a flat recall row `{host, vuln_class, kind, claim, text, ts, app_fingerprint, distance}`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_memory_record.py
from amaterasu.agent.memory.record import MemoryRecord


def _rec(**kw):
    base = dict(host="app.x.com", vuln_class="idor", kind="probe",
                claim="id param not authz-checked", text="tried id=2 -> 200",
                ts="2026-07-09T00:00:00Z")
    base.update(kw)
    return MemoryRecord(**base)


def test_fingerprint_stable_and_class_sensitive():
    a = _rec()
    b = _rec(text="different text", ts="2026-07-09T09:99:99Z")
    assert a.fingerprint() == b.fingerprint()          # text/ts not identifying
    c = _rec(vuln_class="ssrf")
    assert a.fingerprint() != c.fingerprint()           # class IS identifying


def test_metadata_is_chroma_safe():
    meta = _rec(app_fingerprint="").to_metadata()
    assert all(isinstance(v, (str, int, float, bool)) for v in meta.values())
    assert None not in meta.values()
    assert meta["vuln_class"] == "idor"


def test_from_hit_flattens():
    row = MemoryRecord.from_hit("tried id=2 -> 200",
                                _rec().to_metadata(), 0.12)
    assert row["host"] == "app.x.com"
    assert row["distance"] == 0.12
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_record.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.memory.record`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/memory/record.py
"""A single memory record: the semantic/narrative unit stored in a tier. The
fingerprint (host|vuln_class|claim) is the Chroma id so re-ingesting the same
claim upserts in place — dedup by construction (spec §2.2)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass


@dataclass
class MemoryRecord:
    host: str
    vuln_class: str
    kind: str
    claim: str
    text: str
    ts: str
    app_fingerprint: str = ""
    source_event_id: str = ""

    def fingerprint(self) -> str:
        key = "|".join(s.strip().lower() for s in
                       (self.host, self.vuln_class, self.claim))
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def to_metadata(self) -> dict:
        return {
            "host": self.host or "",
            "vuln_class": self.vuln_class or "",
            "kind": self.kind or "",
            "claim": self.claim or "",
            "ts": self.ts or "",
            "app_fingerprint": self.app_fingerprint or "",
            "source_event_id": self.source_event_id or "",
        }

    @staticmethod
    def from_hit(document: str, meta: dict, distance: float) -> dict:
        return {
            "host": meta.get("host", ""),
            "vuln_class": meta.get("vuln_class", ""),
            "kind": meta.get("kind", ""),
            "claim": meta.get("claim", ""),
            "text": document,
            "ts": meta.get("ts", ""),
            "app_fingerprint": meta.get("app_fingerprint", ""),
            "distance": distance,
        }
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_record.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/memory/record.py agent/tests/test_memory_record.py
git commit -m "feat(memory): MemoryRecord dataclass + dedup fingerprint + Chroma round-trip (reasoning slice-1 t2)"
```

---

### Task 3: `MemoryStore` (Chroma wrapper — dedup upsert, query, fail-safe)

**Files:**
- Create: `agent/memory/store.py`
- Test: `agent/tests/test_memory_store.py`

**Interfaces:**
- Consumes: `MemoryRecord` (Task 2); `amaterasu.rag.embed.Embedder` + `amaterasu.rag.config.QUERY_PREFIX` (existing).
- Produces:
  - `class MemoryStore(path, name, *, embedder=None, client=None)` — Chroma-backed, cosine. `embedder`/`client` injectable for tests (defaults: real `Embedder()`, `chromadb.PersistentClient`).
  - `.add(records: list[MemoryRecord]) -> None` — embeds `record.text`, upserts by `fingerprint()` (dedup).
  - `.search(query: str, k: int) -> list[dict]` — returns `MemoryRecord.from_hit` rows, nearest first. Empty/broken store → `[]`, never raises.
  - `.count() -> int`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_memory_store.py
from amaterasu.agent.memory.record import MemoryRecord
from amaterasu.agent.memory.store import MemoryStore


class FakeEmbedder:
    """Deterministic 3-dim vectors keyed on a substring, so nearest-neighbour is
    predictable without the real model."""
    def encode(self, texts):
        out = []
        for t in texts:
            t = t.lower()
            out.append([1.0 if "idor" in t else 0.0,
                        1.0 if "ssrf" in t else 0.0,
                        1.0 if "xss" in t else 0.0])
        return out


def _store(tmp_path):
    return MemoryStore(tmp_path / "chroma", "run_memory",
                       embedder=FakeEmbedder())


def _rec(vuln_class, claim, text, ts="2026-07-09T00:00:00Z"):
    return MemoryRecord(host="app.x.com", vuln_class=vuln_class, kind="probe",
                        claim=claim, text=text, ts=ts)


def test_add_then_search_returns_nearest(tmp_path):
    s = _store(tmp_path)
    s.add([_rec("idor", "id not checked", "idor on id param"),
           _rec("ssrf", "url fetch", "ssrf via url param")])
    hits = s.search("idor lead", k=1)
    assert len(hits) == 1
    assert hits[0]["vuln_class"] == "idor"


def test_same_fingerprint_dedups(tmp_path):
    s = _store(tmp_path)
    s.add([_rec("idor", "id not checked", "first observation")])
    s.add([_rec("idor", "id not checked", "second observation", ts="later")])
    assert s.count() == 1   # same host|class|claim → upsert, not a second row


def test_missing_store_is_empty_not_crash(tmp_path):
    s = _store(tmp_path)
    assert s.search("anything", k=5) == []
    assert s.count() == 0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_store.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.memory.store`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/memory/store.py
"""A Chroma collection of MemoryRecords. Mirrors rag/store.py but the unit is a
MemoryRecord, and the id is the record fingerprint so re-ingestion upserts in
place. Fail-safe: any store/embed error degrades to empty (spec §6)."""
from __future__ import annotations

from pathlib import Path

from amaterasu.agent.memory.record import MemoryRecord
from amaterasu.rag.config import QUERY_PREFIX


class MemoryStore:
    def __init__(self, path, name: str, *, embedder=None, client=None):
        self.path = Path(path)
        self.name = name if len(name) >= 3 else name + "_col"
        self._embedder = embedder
        self._client = client
        self._col = None

    def _embed(self, texts: list[str]) -> list[list[float]]:
        if self._embedder is None:
            from amaterasu.rag.embed import Embedder
            self._embedder = Embedder()
        return self._embedder.encode(texts)

    def _collection(self):
        if self._col is None:
            if self._client is None:
                import chromadb
                self._client = chromadb.PersistentClient(path=str(self.path))
            self._col = self._client.get_or_create_collection(
                self.name, metadata={"hnsw:space": "cosine"})
        return self._col

    def add(self, records: list[MemoryRecord]) -> None:
        if not records:
            return
        try:
            vectors = self._embed([r.text for r in records])
            self._collection().upsert(
                ids=[r.fingerprint() for r in records],
                embeddings=vectors,
                documents=[r.text for r in records],
                metadatas=[r.to_metadata() for r in records],
            )
        except Exception as exc:   # spec §6: never raise into a caller
            print(f"memory store: add failed ({exc}) — skipped")

    def search(self, query: str, k: int) -> list[dict]:
        try:
            vec = self._embed([QUERY_PREFIX + query])[0]
            res = self._collection().query(
                query_embeddings=[vec], n_results=k,
                include=["documents", "metadatas", "distances"])
        except Exception as exc:
            print(f"memory store: search failed ({exc}) — empty")
            return []
        ids = res.get("ids", [[]])[0]
        return [MemoryRecord.from_hit(res["documents"][0][i],
                                      res["metadatas"][0][i],
                                      res["distances"][0][i])
                for i in range(len(ids))]

    def count(self) -> int:
        try:
            return self._collection().count()
        except Exception:
            return 0
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_store.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/memory/store.py agent/tests/test_memory_store.py
git commit -m "feat(memory): MemoryStore Chroma wrapper — dedup upsert, fail-safe search (reasoning slice-1 t3)"
```

---

### Task 4: `MemoryWriter` (event → record, deterministic, unknown-kind safe)

**Files:**
- Create: `agent/memory/writer.py`
- Test: `agent/tests/test_memory_writer.py`

**Interfaces:**
- Consumes: `MemoryRecord` (Task 2), `MemoryStore` (Task 3), `amaterasu.agent.telemetry.parse_events` (existing).
- Produces:
  - `record_for_event(evt: dict) -> MemoryRecord | None` — deterministic map; `None` for events with no hunt semantics (e.g. `heartbeat`, `llm_call`).
  - `class MemoryWriter(store: MemoryStore)`:
    - `.ingest_event(evt: dict) -> bool` — writes one record, returns whether it wrote.
    - `.ingest_events(events: list[dict]) -> int` — count written.
    - `.ingest_path(events_path) -> int` — `parse_events` then `ingest_events`; missing file → 0.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_memory_writer.py
from amaterasu.agent.memory.writer import MemoryWriter, record_for_event


class _CollectStore:
    def __init__(self):
        self.records = []
    def add(self, recs):
        self.records.extend(recs)


def _evt(type, detail, *, host="app.x.com", eid="e1"):
    return {"id": eid, "ts": "2026-07-09T00:00:00Z", "host": host,
            "phase": "hunt", "type": type, "detail": detail}


def test_consult_event_becomes_record():
    r = record_for_event(_evt("consult",
                              {"reason": "blocked", "advice_summary": "try X",
                               "leads": ["idor"]}))
    assert r is not None
    assert r.kind == "consult" and r.host == "app.x.com"
    assert "try X" in r.text


def test_heartbeat_is_skipped():
    assert record_for_event(_evt("heartbeat", {})) is None
    assert record_for_event(_evt("llm_call", {"cost_usd": 0.01})) is None


def test_unknown_kind_falls_back_not_crash():
    # a novel SP4 event kind we never special-cased still lands as memory
    r = record_for_event(_evt("copilot_surface", {"note": "new endpoint /admin"}))
    assert r is not None
    assert r.kind == "copilot_surface"


def test_ingest_events_writes_and_counts():
    store = _CollectStore()
    n = MemoryWriter(store).ingest_events([
        _evt("consult", {"reason": "blocked", "advice_summary": "a"}),
        _evt("heartbeat", {}),
    ])
    assert n == 1 and len(store.records) == 1
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_writer.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.memory.writer`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/memory/writer.py
"""Deterministic events.jsonl → memory ingestion. ZERO LLM. Known hunt events map
to a typed claim/text; unknown kinds fall back to a generic summary (so new SP4
event kinds still land); pure-telemetry noise is skipped. Never raises (spec §6)."""
from __future__ import annotations

import json

from amaterasu.agent.memory.record import MemoryRecord
from amaterasu.agent.telemetry import parse_events

# Events with no hunt semantics — pure telemetry/noise. Skipped.
_SKIP_TYPES = {"heartbeat", "llm_call", "tool_call", "phase"}


def _detail_str(detail: dict, *keys) -> str:
    for k in keys:
        v = detail.get(k)
        if v:
            return str(v)
    return ""


def record_for_event(evt: dict) -> MemoryRecord | None:
    if not isinstance(evt, dict):
        return None
    etype = str(evt.get("type", ""))
    if etype in _SKIP_TYPES:
        return None
    detail = evt.get("detail") or {}
    host = evt.get("host") or ""
    ts = evt.get("ts") or ""
    eid = str(evt.get("id", ""))
    vuln_class = _detail_str(detail, "vuln_class")
    if not vuln_class:
        leads = detail.get("leads")
        if isinstance(leads, (list, tuple)) and leads:
            vuln_class = str(leads[0])
    # claim = the stable identifying summary; text = the fuller narrative line.
    claim = _detail_str(detail, "reason", "action", "kill_reason", "note",
                        "claim") or etype
    text = json.dumps({"type": etype, **detail}, default=str, sort_keys=True)[:800]
    return MemoryRecord(host=host, vuln_class=vuln_class, kind=etype,
                        claim=claim, text=text, ts=ts, source_event_id=eid)


class MemoryWriter:
    def __init__(self, store):
        self.store = store

    def ingest_event(self, evt: dict) -> bool:
        rec = record_for_event(evt)
        if rec is None:
            return False
        self.store.add([rec])
        return True

    def ingest_events(self, events: list[dict]) -> int:
        recs = [r for r in (record_for_event(e) for e in events) if r is not None]
        if recs:
            self.store.add(recs)
        return len(recs)

    def ingest_path(self, events_path) -> int:
        return self.ingest_events(parse_events(events_path))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_writer.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/memory/writer.py agent/tests/test_memory_writer.py
git commit -m "feat(memory): deterministic MemoryWriter (event->record, unknown-kind safe) (reasoning slice-1 t4)"
```

---

### Task 5: `recall()` (two-tier merge, top-k, staleness flag)

**Files:**
- Create: `agent/memory/recall.py`
- Test: `agent/tests/test_memory_recall.py`

**Interfaces:**
- Consumes: `MemoryStore` (Task 3), `amaterasu.agent.config.RECALL_K`.
- Produces:
  - `recall(query: str, *, run_store, target_store=None, k=RECALL_K, current_app_fingerprint="") -> list[dict]` — merges both tiers, nearest-first (by `distance`), caps at `k`. Each row gains `tier` (`"run"`/`"target"`) and `stale` (bool). A `target` hit is `stale` when `current_app_fingerprint` is non-empty AND differs from the hit's `app_fingerprint`. Run hits are never stale. Never raises.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_memory_recall.py
from amaterasu.agent.memory.recall import recall


class FakeStore:
    def __init__(self, rows):
        self._rows = rows
    def search(self, query, k):
        return self._rows[:k]


def _row(vc, dist, app_fp=""):
    return {"host": "h", "vuln_class": vc, "kind": "probe", "claim": vc,
            "text": vc, "ts": "t", "app_fingerprint": app_fp, "distance": dist}


def test_merges_and_sorts_by_distance():
    run = FakeStore([_row("idor", 0.30)])
    tgt = FakeStore([_row("ssrf", 0.10)])
    hits = recall("q", run_store=run, target_store=tgt, k=6)
    assert [h["vuln_class"] for h in hits] == ["ssrf", "idor"]
    assert hits[0]["tier"] == "target" and hits[1]["tier"] == "run"


def test_target_hit_stale_on_app_fingerprint_change():
    tgt = FakeStore([_row("idor", 0.1, app_fp="v13")])
    hits = recall("q", run_store=FakeStore([]), target_store=tgt,
                  current_app_fingerprint="v14")
    assert hits[0]["stale"] is True


def test_run_hit_never_stale():
    run = FakeStore([_row("idor", 0.1, app_fp="v13")])
    hits = recall("q", run_store=run, current_app_fingerprint="v14")
    assert hits[0]["stale"] is False


def test_broken_store_degrades_to_empty():
    class Boom:
        def search(self, q, k):
            raise RuntimeError("chroma down")
    assert recall("q", run_store=Boom()) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_recall.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.memory.recall`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/memory/recall.py
"""Two-tier recall: merge RunMemory + TargetMemory nearest-first, tag tier, flag
a durable (target) hit stale when the app fingerprint moved on (spec §2.2, §6).
Staleness never suppresses — it only annotates for the caller to re-check."""
from __future__ import annotations

from amaterasu.agent.config import RECALL_K


def _safe_search(store, query, k):
    if store is None:
        return []
    try:
        return list(store.search(query, k))
    except Exception as exc:
        print(f"memory recall: store search failed ({exc}) — empty")
        return []


def recall(query, *, run_store, target_store=None, k=RECALL_K,
           current_app_fingerprint=""):
    rows = []
    for row in _safe_search(run_store, query, k):
        rows.append({**row, "tier": "run", "stale": False})
    for row in _safe_search(target_store, query, k):
        stale = bool(current_app_fingerprint) and \
            row.get("app_fingerprint", "") != current_app_fingerprint
        rows.append({**row, "tier": "target", "stale": stale})
    rows.sort(key=lambda r: r.get("distance", 1.0))
    return rows[:k]
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_recall.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/memory/recall.py agent/tests/test_memory_recall.py
git commit -m "feat(memory): two-tier recall merge + staleness flag (reasoning slice-1 t5)"
```

---

### Task 6: `mcp__memory__recall` server + registry entry

**Files:**
- Create: `agent/mcp/memory_mcp_server.py`
- Modify: `agent/mcp/amaterasu-mcp.json` (add `memory` server)
- Test: `agent/tests/test_memory_mcp.py`

**Interfaces:**
- Consumes: `recall` (Task 5), `MemoryStore` (Task 3), `RunContext` (Task 1), `amaterasu.agent.config` collection-name constants.
- Produces:
  - `_stores() -> tuple[MemoryStore | None, MemoryStore | None]` — builds `(run_store, target_store)` from env `AMATERASU_APEX_DIR` + `AMATERASU_RUN_ID`. Missing env → `(None, None)` (recall then returns `[]`, fail-safe).
  - MCP tool `recall(query: str, k: int = RECALL_K) -> list[dict]` on `FastMCP("amaterasu-memory")`.
- **Note:** granting this server to the hunt persona's `allowedTools` is **Slice 2**, not here. This task only builds + registers it.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_memory_mcp.py
import json
from pathlib import Path

import amaterasu.agent.mcp.memory_mcp_server as srv


def test_stores_none_without_env(monkeypatch):
    monkeypatch.delenv("AMATERASU_APEX_DIR", raising=False)
    monkeypatch.delenv("AMATERASU_RUN_ID", raising=False)
    run_store, target_store = srv._stores()
    assert run_store is None and target_store is None


def test_stores_point_at_run_and_target_dirs(monkeypatch, tmp_path):
    monkeypatch.setenv("AMATERASU_APEX_DIR", str(tmp_path))
    monkeypatch.setenv("AMATERASU_RUN_ID", "run-0007")
    run_store, target_store = srv._stores()
    assert Path(run_store.path) == tmp_path / "run-0007" / "run-memory" / "chroma"
    assert Path(target_store.path) == tmp_path / "memory" / "chroma"


def test_registry_has_memory_server():
    reg = json.loads(
        (Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json").read_text())
    assert "memory" in reg["mcpServers"]
    assert reg["mcpServers"]["memory"]["args"][-1].endswith("memory_mcp_server")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_memory_mcp.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.mcp.memory_mcp_server`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/mcp/memory_mcp_server.py
"""MCP server exposing two-tier recall to the hunt agent (pull-not-push). Read-only:
recall never mutates a store and never sends traffic. Stores are located from the
SAME env the orchestrator sets (AMATERASU_APEX_DIR) plus AMATERASU_RUN_ID. Missing
env → no stores → recall returns [] (fail-safe, spec §6)."""
from __future__ import annotations

import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from amaterasu.agent.config import (RECALL_K, RUN_MEMORY_COLLECTION,
                                    RUN_MEMORY_DIRNAME, TARGET_MEMORY_COLLECTION,
                                    TARGET_MEMORY_DIRNAME)
from amaterasu.agent.memory.recall import recall as _recall
from amaterasu.agent.memory.store import MemoryStore

mcp = FastMCP("amaterasu-memory")


def _stores():
    apex = os.environ.get("AMATERASU_APEX_DIR")
    run_id = os.environ.get("AMATERASU_RUN_ID")
    if not apex or not run_id:
        return None, None
    apex_dir = Path(apex)
    run_store = MemoryStore(
        apex_dir / run_id / RUN_MEMORY_DIRNAME / "chroma", RUN_MEMORY_COLLECTION)
    target_store = MemoryStore(
        apex_dir / TARGET_MEMORY_DIRNAME / "chroma", TARGET_MEMORY_COLLECTION)
    return run_store, target_store


@mcp.tool()
def recall(query: str, k: int = RECALL_K) -> list[dict]:
    """Semantic recall over RunMemory + TargetMemory for the current run/target.
    Returns compact nearest-first rows; a `stale` flag marks a durable hit whose
    app fingerprint has moved on. Empty list when memory is absent."""
    run_store, target_store = _stores()
    return _recall(query, run_store=run_store, target_store=target_store, k=k)


if __name__ == "__main__":
    mcp.run()
```

Add to `agent/mcp/amaterasu-mcp.json` under `mcpServers` (after `"replay"`):

```json
    "memory": {
      "command": "python3",
      "args": ["-m", "amaterasu.agent.mcp.memory_mcp_server"]
    },
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_memory_mcp.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Run the full memory suite + commit**

Run: `python3 -m pytest agent/tests/test_memory_run_context.py agent/tests/test_memory_record.py agent/tests/test_memory_store.py agent/tests/test_memory_writer.py agent/tests/test_memory_recall.py agent/tests/test_memory_mcp.py -v`
Expected: PASS (all)

```bash
git add agent/mcp/memory_mcp_server.py agent/mcp/amaterasu-mcp.json agent/tests/test_memory_mcp.py
git commit -m "feat(memory): mcp__memory__recall server + registry entry (reasoning slice-1 t6)"
```

---

## Self-Review

**Spec coverage (Slice 1 scope only — §8 first bullet):**
- `RunMemory` (per-run, reset each run) → Task 1 `RunContext` (fresh vs resume run-id) + Task 3 `MemoryStore` at `run_memory_dir`. ✓
- `TargetMemory` (per-apex, durable) → Task 1 `target_memory_dir` + Task 3 store. ✓ (run-end distillation RunMemory→TargetMemory is **Strategist-driven, Slice 3** — correctly out of scope here.)
- `MemoryWriter` deterministic ingestion of `events.jsonl`, zero LLM, corrupt/absent → empty → Task 4 (+ `_SKIP_TYPES`, unknown-kind fallback, `parse_events` reuse). ✓
- Dedup on stable fields (host+class+claim) + staleness → Task 2 `fingerprint()` (dedup) + Task 5 `stale` flag. ✓
- `mcp__memory__recall`, compact top-k + `stale` flag → Task 5 + Task 6. ✓
- Fail-safe everywhere (spec §6) → Tasks 1/3/4/5/6 all guard. ✓
- **Deferred by design (noted in-task):** hunter/orchestrator wiring, persona `allowedTools` grant, live event tailing, app-fingerprint sourcing → Slices 2/3.

**Placeholder scan:** no TBD/"handle edge cases"/bare "write tests" — every code + test step carries real content. ✓

**Type consistency:** `MemoryRecord` fields + `fingerprint()`/`to_metadata()`/`from_hit()` used identically in Tasks 3–5; `MemoryStore(path, name, *, embedder, client)` + `.add`/`.search`/`.count` consistent across Tasks 3/5/6; `recall(query, *, run_store, target_store, k, current_app_fingerprint)` matches between Task 5 def and Task 6 call; config constant names (`RUN_MEMORY_DIRNAME`, `TARGET_MEMORY_DIRNAME`, `RUN_MEMORY_COLLECTION`, `TARGET_MEMORY_COLLECTION`, `RECALL_K`) identical across Tasks 1/3/6. ✓

**Known real-world caveat:** the two tiers use SEPARATE `PersistentClient`s (distinct dirs) — intentional (per-run vs per-apex isolation, and no global memory). `MemoryStore.search` returns `[]` on a never-written collection, so `recall` is safe before any ingest.
