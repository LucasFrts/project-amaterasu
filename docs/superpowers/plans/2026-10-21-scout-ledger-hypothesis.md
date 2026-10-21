# Scout + Ledger + Hypothesis Layer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. **This run uses the Workflow tool** (operator-chosen) instead of either skill's own dispatch mechanism — the task/step structure below is what the workflow script's `agent()` calls execute.

**Goal:** Add a cross-program layer above the amaterasu orchestrator — a findings
Ledger, a HackerOne program Scout, and a two-role pre-run Hypothesis generator — so
confirmed findings get tracked to a terminal outcome and new runs target
higher-signal programs with a seeded first guess, instead of every apex being
hand-picked and every finding's post-confirm fate living only in the operator's head.

**Architecture:** Three small, independently-testable packages (`amaterasu/ledger/`,
`amaterasu/scout/`), each pure-code except the two Hypothesis roles (the only LLM
judgment calls, provider-injected like every other phase). No changes to
`agent/orchestrator.py`, `agent/hunt.py`, `agent/validate.py`, or any in-hunt-loop
module — this layer runs before an apex's `state.json` exists (Scout, Hypothesis) or
independently of any run (Ledger).

**Tech Stack:** Python 3.10, stdlib `argparse`/`json`/`dataclasses`/`importlib`,
reuses `agent/vuln_catalog.normalize_vuln_class`, `rag/mcp_server.search_core`, and
`dependencies/mcp/hackerone-mcp/server.py`'s `get_program_stats`/`get_program_policy`.

**Spec:** `docs/superpowers/specs/2026-10-21-scout-ledger-hypothesis-design.md`
(executors must read this alongside the plan — it has the full rationale, the
`vuln_class`/`normalize_vuln_class` behavior verified against live code, and the
`search_disclosed_reports` degradation that changed the under-scanned signal).

## Global Constraints

- Every external seam (HackerOne client, RAG query, LLM provider, wall clock) is
  injectable — no test may hit a real network or import the real embedder/store.
- `vuln_class` fields are always the output of
  `vuln_catalog.normalize_vuln_class(raw, elog=..., caller=...)` — never stored raw,
  never re-implemented locally.
- Ledger is never the sole record of a finding — it indexes `finding_path` pointing
  at the real file under `targets/<apex>/findings/`; it never writes/deletes that file.
- Scout/Hypothesis never auto-launch a hunt or write to an apex's `state.json` —
  Hypothesis writes only to a new sidecar file, `targets/<apex>/hypothesis.json`.
- No code in this plan may weaken, bypass, or reimplement the scope gate, ROE, or
  7-Question validate gate.
- Offline suite stays green:
  `cd amaterasu && CUDA_VISIBLE_DEVICES="" HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 python3 -m pytest ledger/tests scout/tests --timeout=90`.

## Review Focus

- A `program` handle with no matching HackerOne team (`get_program_stats`/
  `get_program_policy` return `{"error": ...}`, verified shape in live `server.py`) —
  Scout must report it as unscored, not crash the whole ranking run.
- A `vuln_class` string that doesn't normalize to a known catalog token (e.g. a typo
  or a brand-new bug class) — must still produce a valid Ledger record / Hypothesis
  entry (pass-through + logged), never raise or silently drop the record.
- A malformed/non-JSON LLM reply from either Hypothesis role — must degrade to zero
  hypotheses for that role, never raise into the CLI.
- Two Ledger records sharing the same `id` (double `add`) — must raise a clear error
  rather than silently overwriting history.
- An empty `structured_scopes`/`scopes` list from `get_program_policy` (a program with
  no public scope, or a fully private program) — apex listing must return `[]`
  cleanly, not KeyError.

---

## File Structure

```
amaterasu/ledger/
  __init__.py
  store.py        # Record model, load/save, add/update_status/stale_records
  cli.py           # argparse: add | update | list | stale
  tests/
    __init__.py
    test_store.py
    test_cli.py

amaterasu/scout/
  __init__.py
  h1_client.py     # HackerOneClient Protocol, RealHackerOneClient, (tests get a Fake)
  apex_list.py     # list_apexes(program, *, client) -> list[dict]
  ranker.py        # score_program(...), rank_programs(...)
  hypothesis.py    # Hypothesis dataclass + parse_hypothesis_reply(...)
  roles.py         # broad_hypothesis(...), specific_hypothesis(...)
  cli.py           # argparse: rank | apexes | hypothesize
  tests/
    __init__.py
    test_h1_client.py
    test_apex_list.py
    test_ranker.py
    test_hypothesis.py
    test_roles.py
    test_cli.py
```

---

### Task 1: Ledger core + CLI

**Files:**
- Create: `amaterasu/ledger/__init__.py`
- Create: `amaterasu/ledger/store.py`
- Create: `amaterasu/ledger/cli.py`
- Test: `amaterasu/ledger/tests/__init__.py`
- Test: `amaterasu/ledger/tests/test_store.py`
- Test: `amaterasu/ledger/tests/test_cli.py`

**Interfaces:**
- Produces (used by Task 3's ranker):
  `load_ledger(path: Path) -> list[dict]`,
  `stale_records(records: list[dict], *, days: int, now: datetime | None = None) -> list[dict]`,
  `rejections_for(records: list[dict], *, program: str, vuln_class: str) -> list[dict]`
  (returns ledger records for that `program` whose latest status is `"rejected"` and
  whose `vuln_class` matches — Task 3 uses this for the down-weight).
- Record shape (dict, matches spec exactly):
  `{"id": str, "program": str, "apex": str, "vuln_class": str, "vuln_class_raw": str,
  "finding_path": str, "severity": str | None, "status": str,
  "history": [{"status": str, "at": "<ISO8601>", "note": str | None}]}`.
- `STATUSES = ("candidate", "confirmed", "submitted", "paid", "rejected", "withdrawn")`.

- [ ] **Step 1: Write failing tests for `store.py`**

```python
# amaterasu/ledger/tests/test_store.py
import pytest
from datetime import datetime, timezone
from amaterasu.ledger.store import (
    load_ledger, save_ledger, add_record, update_status, stale_records,
    rejections_for, STATUSES,
)

def test_add_record_creates_candidate_with_history(tmp_path):
    records = []
    rec = add_record(records, id="p-f1", program="privy.io", apex="privy.io",
                      vuln_class_raw="postMessage-origin-validation",
                      finding_path="targets/privy.io/findings/F02a-doc.md",
                      severity="medium",
                      now=datetime(2026, 9, 2, 22, 53, tzinfo=timezone.utc))
    assert rec["status"] == "confirmed"
    assert rec["vuln_class"] == "postmessage-origin-validation"
    assert rec["history"] == [{"status": "confirmed",
                                "at": "2026-09-02T22:53:00+00:00", "note": None}]
    assert records == [rec]

def test_add_record_duplicate_id_raises():
    records = [{"id": "dup", "program": "p", "apex": "p", "vuln_class": "x",
                "vuln_class_raw": "x", "finding_path": "f", "severity": None,
                "status": "confirmed", "history": []}]
    with pytest.raises(ValueError, match="dup"):
        add_record(records, id="dup", program="p", apex="p",
                    vuln_class_raw="x", finding_path="f")

def test_update_status_appends_history_and_mutates_status():
    records = []
    add_record(records, id="p-f1", program="privy.io", apex="privy.io",
               vuln_class_raw="x", finding_path="f",
               now=datetime(2026, 9, 2, tzinfo=timezone.utc))
    rec = update_status(records, "p-f1", "rejected", note="out of scope",
                         now=datetime(2026, 9, 10, tzinfo=timezone.utc))
    assert rec["status"] == "rejected"
    assert rec["history"][-1] == {"status": "rejected",
                                   "at": "2026-09-10T00:00:00+00:00",
                                   "note": "out of scope"}

def test_update_status_unknown_id_raises():
    with pytest.raises(KeyError, match="nope"):
        update_status([], "nope", "rejected")

def test_update_status_invalid_status_raises():
    records = []
    add_record(records, id="p-f1", program="p", apex="p", vuln_class_raw="x",
               finding_path="f")
    with pytest.raises(ValueError, match="bogus"):
        update_status(records, "p-f1", "bogus")

def test_stale_records_returns_only_aged_confirmed():
    records = []
    add_record(records, id="old", program="p", apex="p", vuln_class_raw="x",
               finding_path="f", now=datetime(2026, 9, 1, tzinfo=timezone.utc))
    add_record(records, id="new", program="p", apex="p", vuln_class_raw="x",
               finding_path="f", now=datetime(2026, 10, 20, tzinfo=timezone.utc))
    out = stale_records(records, days=7,
                         now=datetime(2026, 10, 21, tzinfo=timezone.utc))
    assert [r["id"] for r in out] == ["old"]

def test_stale_records_excludes_non_confirmed():
    records = []
    add_record(records, id="a", program="p", apex="p", vuln_class_raw="x",
               finding_path="f", now=datetime(2026, 9, 1, tzinfo=timezone.utc))
    update_status(records, "a", "submitted",
                   now=datetime(2026, 9, 2, tzinfo=timezone.utc))
    out = stale_records(records, days=7,
                         now=datetime(2026, 10, 21, tzinfo=timezone.utc))
    assert out == []

def test_rejections_for_matches_program_and_class():
    records = []
    add_record(records, id="a", program="privy.io", apex="privy.io",
               vuln_class_raw="ssrf", finding_path="f")
    update_status(records, "a", "rejected")
    assert len(rejections_for(records, program="privy.io", vuln_class="ssrf")) == 1
    assert rejections_for(records, program="privy.io", vuln_class="xss") == []
    assert rejections_for(records, program="other.io", vuln_class="ssrf") == []

def test_save_and_load_roundtrip(tmp_path):
    path = tmp_path / "ledger.json"
    records = []
    add_record(records, id="a", program="p", apex="p", vuln_class_raw="x",
               finding_path="f")
    save_ledger(path, records)
    assert load_ledger(path) == records

def test_load_missing_file_returns_empty(tmp_path):
    assert load_ledger(tmp_path / "missing.json") == []
```

- [ ] **Step 2: Run tests, confirm failure**

Run: `cd amaterasu && python3 -m pytest ledger/tests/test_store.py -v`
Expected: FAIL (`ModuleNotFoundError: amaterasu.ledger.store`)

- [ ] **Step 3: Implement `amaterasu/ledger/store.py`**

Define `STATUSES`. `add_record(records, *, id, program, apex, vuln_class_raw,
finding_path, status="confirmed", severity=None, note=None, now=None, elog=None,
caller="ledger") -> dict`: default `status` is `"confirmed"` (the only status a
freshly-discovered finding can enter the ledger at — `"candidate"` entries aren't
ledger-worthy until they're actually confirmed, per the spec's G1 framing); raise
`ValueError(f"duplicate id: {id}")` if `id` already present in `records`; compute
`vuln_class` via `vuln_catalog.normalize_vuln_class(vuln_class_raw, elog=elog,
caller=caller)`; `now` defaults to `datetime.now(timezone.utc)`; append the new
record dict (shape above) to `records` in place and return it.
`update_status(records, id, status, *, note=None, now=None) -> dict`: raise
`KeyError(id)` if no record matches; raise `ValueError(status)` if not in
`STATUSES`; mutate `status` and append a history entry; return the record.
`stale_records(records, *, days, now=None) -> list[dict]`: `now` defaults to current
UTC time; a record qualifies if its current `status == "confirmed"` and
`now - <last history entry's "at">  >= timedelta(days=days)`.
`rejections_for(records, *, program, vuln_class) -> list[dict]`: records matching
`program` and `vuln_class` whose current `status == "rejected"`.
`load_ledger(path: Path) -> list[dict]`: `json.loads` the file, `[]` if missing.
`save_ledger(path: Path, records: list[dict]) -> None`: atomic write (write to a
`.tmp` sibling, `os.replace`), creating parent dirs if needed.

- [ ] **Step 4: Run tests, confirm pass**

Run: `cd amaterasu && python3 -m pytest ledger/tests/test_store.py -v`
Expected: PASS (all cases)

- [ ] **Step 5: Write failing tests for `cli.py`**

```python
# amaterasu/ledger/tests/test_cli.py
import json
from amaterasu.ledger.cli import main

def test_add_then_list_roundtrip(tmp_path, capsys):
    path = tmp_path / "ledger.json"
    main(["--path", str(path), "add", "--id", "a", "--program", "privy.io",
          "--apex", "privy.io", "--vuln-class", "ssrf",
          "--finding-path", "targets/privy.io/findings/x.md"])
    main(["--path", str(path), "list"])
    out = capsys.readouterr().out
    assert "privy.io" in out and "ssrf" in out

def test_update_then_stale(tmp_path, capsys):
    path = tmp_path / "ledger.json"
    main(["--path", str(path), "add", "--id", "a", "--program", "p", "--apex", "p",
          "--vuln-class", "ssrf", "--finding-path", "f"])
    main(["--path", str(path), "update", "--id", "a", "--status", "rejected"])
    data = json.loads(path.read_text())
    assert data[0]["status"] == "rejected"

def test_stale_reports_nothing_for_fresh_ledger(tmp_path, capsys):
    path = tmp_path / "ledger.json"
    main(["--path", str(path), "add", "--id", "a", "--program", "p", "--apex", "p",
          "--vuln-class", "ssrf", "--finding-path", "f"])
    main(["--path", str(path), "stale", "--days", "9999"])
    assert "a" not in capsys.readouterr().out
```

- [ ] **Step 6: Run tests, confirm failure**

Run: `cd amaterasu && python3 -m pytest ledger/tests/test_cli.py -v`
Expected: FAIL (`ModuleNotFoundError`)

- [ ] **Step 7: Implement `amaterasu/ledger/cli.py`**

`main(argv: list[str] | None = None) -> None` with `argparse` subcommands:
`add --id --program --apex --vuln-class --finding-path [--severity] [--status]`,
`update --id --status [--note]`, `list` (prints one line per record: id, program,
vuln_class, status), `stale --days N` (prints ids + days-since-confirmed for each
hit from `stale_records`). A top-level `--path` (default
`Path(__file__).parent / "ledger.json"`) selects the ledger file; every subcommand
loads, mutates via `store.py`, and (for `add`/`update`) saves back.

- [ ] **Step 8: Run tests, confirm pass**

Run: `cd amaterasu && python3 -m pytest ledger/tests -v`
Expected: PASS (all cases)

- [ ] **Step 9: Commit**

```bash
git add amaterasu/ledger
git commit -m "feat(ledger): add findings ledger core + CLI"
```

---

### Task 2: Scout HackerOne client adapter + apex listing

**Files:**
- Create: `amaterasu/scout/__init__.py`
- Create: `amaterasu/scout/h1_client.py`
- Create: `amaterasu/scout/apex_list.py`
- Test: `amaterasu/scout/tests/__init__.py`
- Test: `amaterasu/scout/tests/test_h1_client.py`
- Test: `amaterasu/scout/tests/test_apex_list.py`

**Interfaces:**
- Produces (used by Tasks 3 and 4):
  `HackerOneClient` (Protocol: `get_program_stats(handle: str) -> dict`,
  `get_program_policy(handle: str) -> dict`), `RealHackerOneClient`,
  `list_apexes(program: str, *, client: HackerOneClient) -> list[dict]` returning
  `[{"identifier": str, "asset_type": str, "bounty_eligible": bool}, ...]` sourced
  from `get_program_policy(program)["scopes"]`.

- [ ] **Step 1: Write failing tests for `h1_client.py`**

```python
# amaterasu/scout/tests/test_h1_client.py
from amaterasu.scout.h1_client import RealHackerOneClient

def test_real_client_delegates_to_loaded_module(monkeypatch):
    client = RealHackerOneClient()
    calls = {}
    client._mod.get_program_stats = lambda h: calls.setdefault("stats", h) or {"program": h}
    client._mod.get_program_policy = lambda h: calls.setdefault("policy", h) or {"scopes": []}
    assert client.get_program_stats("privy")["program"] == "privy"
    assert client.get_program_policy("privy")["scopes"] == []
    assert calls == {"stats": "privy", "policy": "privy"}

def test_real_client_loads_the_live_server_module():
    client = RealHackerOneClient()
    assert hasattr(client._mod, "get_program_stats")
    assert hasattr(client._mod, "get_program_policy")
```

- [ ] **Step 2: Run tests, confirm failure**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_h1_client.py -v`
Expected: FAIL (`ModuleNotFoundError`)

- [ ] **Step 3: Implement `amaterasu/scout/h1_client.py`**

Define `HackerOneClient` as a `typing.Protocol` with the two methods. `RealHackerOneClient.__init__(self, server_path: Path | None = None)`: default
`server_path` is
`Path(__file__).resolve().parents[2] / "dependencies" / "mcp" / "hackerone-mcp" / "server.py"`
(mirrors the exact loading pattern in `agent/tests/test_hackerone_mcp.py`'s `_load()`
— `importlib.util.spec_from_file_location` + `module_from_spec` + `exec_module`);
store the loaded module as `self._mod`; `get_program_stats`/`get_program_policy`
delegate to `self._mod.get_program_stats`/`get_program_policy`.

- [ ] **Step 4: Run tests, confirm pass**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_h1_client.py -v`
Expected: PASS

- [ ] **Step 5: Write failing tests for `apex_list.py`**

```python
# amaterasu/scout/tests/test_apex_list.py
from amaterasu.scout.apex_list import list_apexes

class FakeClient:
    def __init__(self, policy): self._policy = policy
    def get_program_stats(self, handle): return {}
    def get_program_policy(self, handle): return self._policy

def test_list_apexes_maps_scopes():
    client = FakeClient({"scopes": [
        {"identifier": "privy.io", "type": "URL", "bounty_eligible": True},
        {"identifier": "docs.privy.io", "type": "URL", "bounty_eligible": False},
    ]})
    out = list_apexes("privy", client=client)
    assert out == [
        {"identifier": "privy.io", "asset_type": "URL", "bounty_eligible": True},
        {"identifier": "docs.privy.io", "asset_type": "URL", "bounty_eligible": False},
    ]

def test_list_apexes_empty_scopes_returns_empty_list():
    client = FakeClient({"scopes": []})
    assert list_apexes("privy", client=client) == []

def test_list_apexes_missing_scopes_key_returns_empty_list():
    client = FakeClient({"error": "Program 'nope' not found"})
    assert list_apexes("nope", client=client) == []
```

- [ ] **Step 6: Run tests, confirm failure**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_apex_list.py -v`
Expected: FAIL

- [ ] **Step 7: Implement `amaterasu/scout/apex_list.py`**

`list_apexes(program: str, *, client: HackerOneClient) -> list[dict]`: call
`client.get_program_policy(program)`, read `.get("scopes", [])`, map each entry's
`identifier`/`type`/`bounty_eligible` keys (as returned by the live
`get_program_policy`) to `{"identifier", "asset_type", "bounty_eligible"}`.

- [ ] **Step 8: Run tests, confirm pass**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_h1_client.py scout/tests/test_apex_list.py -v`
Expected: PASS

- [ ] **Step 9: Commit**

```bash
git add amaterasu/scout/__init__.py amaterasu/scout/h1_client.py amaterasu/scout/apex_list.py amaterasu/scout/tests/__init__.py amaterasu/scout/tests/test_h1_client.py amaterasu/scout/tests/test_apex_list.py
git commit -m "feat(scout): add HackerOne client adapter + apex listing"
```

---

### Task 3: Scout ranker

**Files:**
- Create: `amaterasu/scout/ranker.py`
- Test: `amaterasu/scout/tests/test_ranker.py`

**Interfaces:**
- Consumes: `HackerOneClient` (Task 2), `ledger.store.rejections_for` (Task 1),
  `rag.mcp_server.search_core(query, k=8, source=None) -> list[dict]` (existing).
- Produces (used by Task 5's CLI): `rank_programs(programs: list[str], *, client:
  HackerOneClient, ledger_records: list[dict], rag_query_fn=search_core,
  vuln_classes: list[str] = ()) -> list[dict]` — returns one dict per program,
  sorted by `combined_score` descending:
  `{"program": str, "combined_score": float, "payout_score": float,
  "under_scanned_score": float, "error": str | None,
  "class_adjustments": {vuln_class: float}}`.

- [ ] **Step 1: Write failing tests for `ranker.py`**

```python
# amaterasu/scout/tests/test_ranker.py
from amaterasu.scout.ranker import rank_programs, score_program

class FakeClient:
    def __init__(self, stats): self._stats = stats
    def get_program_stats(self, handle): return self._stats.get(handle, {"error": "not found"})
    def get_program_policy(self, handle): return {"scopes": []}

def fake_rag(query, k=8, source=None):
    return []  # no local writeup hits -> maximally "under-scanned"

def test_score_program_combines_payout_and_under_scanned():
    client = FakeClient({"privy": {"program": "privy",
                                    "avg_bounty_upper": 5000,
                                    "resolved_reports": 10,
                                    "launched_at": "2026-01-01"}})
    result = score_program("privy", client=client, rag_query_fn=fake_rag,
                            ledger_records=[], vuln_classes=[])
    assert result["error"] is None
    assert 0.0 <= result["payout_score"] <= 1.0
    assert 0.0 <= result["under_scanned_score"] <= 1.0
    assert result["combined_score"] == pytest.approx(
        (result["payout_score"] + result["under_scanned_score"]) / 2)

def test_score_program_missing_program_reports_error_not_crash():
    client = FakeClient({})
    result = score_program("ghost", client=client, rag_query_fn=fake_rag,
                            ledger_records=[], vuln_classes=[])
    assert result["error"] == "not found"
    assert result["combined_score"] == 0.0

def test_rank_programs_sorts_descending_and_skips_none():
    client = FakeClient({
        "rich": {"program": "rich", "avg_bounty_upper": 20000,
                 "resolved_reports": 1, "launched_at": "2026-10-01"},
        "poor": {"program": "poor", "avg_bounty_upper": 100,
                 "resolved_reports": 500, "launched_at": "2020-01-01"},
    })
    out = rank_programs(["rich", "poor", "ghost"], client=client,
                         rag_query_fn=fake_rag, ledger_records=[])
    assert [r["program"] for r in out] == ["rich", "poor", "ghost"]

def test_class_adjustment_downweights_rejected_class_not_to_zero():
    ledger = [{"id": "a", "program": "privy", "apex": "privy", "vuln_class": "ssrf",
               "vuln_class_raw": "ssrf", "finding_path": "f", "severity": None,
               "status": "rejected", "history": []}]
    client = FakeClient({"privy": {"program": "privy", "avg_bounty_upper": 5000,
                                    "resolved_reports": 10,
                                    "launched_at": "2026-01-01"}})
    result = score_program("privy", client=client, rag_query_fn=fake_rag,
                            ledger_records=ledger, vuln_classes=["ssrf"])
    assert 0.0 < result["class_adjustments"]["ssrf"] < 1.0
```

(add `import pytest` at top of the test file for `pytest.approx`)

- [ ] **Step 2: Run tests, confirm failure**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_ranker.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `amaterasu/scout/ranker.py`**

`score_program(program, *, client, rag_query_fn, ledger_records, vuln_classes=())`:
call `client.get_program_stats(program)`; if it has an `"error"` key, return
`{"program": program, "combined_score": 0.0, "payout_score": 0.0,
"under_scanned_score": 0.0, "error": stats["error"], "class_adjustments": {}}`.
Otherwise: `payout_score` = a bounded normalization of `avg_bounty_upper` (e.g.
`min(1.0, (avg_bounty_upper or 0) / 10000)` — a $10k+ upper bound maxes the score;
this specific divisor is a starting default per the spec's "left to the builder",
not re-derived here). `under_scanned_score` combines (equal-weighted, 3-way average):
(a) `rag_query_fn(f"{program} disclosed report", k=8, source="bbd")` — fewer hits
scores higher, e.g. `1.0 - min(1.0, len(hits) / 8)`; (b) `resolved_reports` — fewer
scores higher, e.g. `1.0 - min(1.0, (resolved_reports or 0) / 500)`; (c) program age
from `launched_at` (parsed `YYYY-MM-DD` prefix) — newer scores higher, e.g. days since
launch, `1.0 - min(1.0, days_since_launch / 1825)` (5-year horizon, a starting
default). `combined_score` = `(payout_score + under_scanned_score) / 2` (50/50 per
spec's starting point). For each class in `vuln_classes`, call
`ledger.store.rejections_for(ledger_records, program=program, vuln_class=cls)`; if
non-empty, set `class_adjustments[cls]` to a down-weight strictly between 0 and 1
(e.g. `0.5`, never 0.0 — per spec A4, a rejection never fully excludes a class) else
`1.0`. `rank_programs(programs, *, client, rag_query_fn, ledger_records,
vuln_classes=())`: map `score_program` over `programs`, sort by `combined_score`
descending (stable sort keeps input order among ties).

- [ ] **Step 4: Run tests, confirm pass**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_ranker.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/scout/ranker.py amaterasu/scout/tests/test_ranker.py
git commit -m "feat(scout): add program ranker (payout x under-scanned x ledger adjustment)"
```

---

### Task 4: Hypothesis output contract

**Files:**
- Create: `amaterasu/scout/hypothesis.py`
- Test: `amaterasu/scout/tests/test_hypothesis.py`

**Interfaces:**
- Produces (used by Task 5): `Hypothesis` dataclass (`vuln_class: str, target_hint:
  str, rationale: str, confidence: float, source: str`),
  `parse_hypothesis_reply(raw: str, *, source: str, elog=None, caller="hypothesis")
  -> list[Hypothesis]` — never raises; returns `[]` on any parse/shape failure.

- [ ] **Step 1: Write failing tests for `hypothesis.py`**

```python
# amaterasu/scout/tests/test_hypothesis.py
from amaterasu.scout.hypothesis import Hypothesis, parse_hypothesis_reply

VALID = '''Some preamble text.
```json
[{"vuln_class": "SSRF", "target_hint": "api.privy.io", "rationale": "new wildcard zone", "confidence": 0.7}]
```
'''

def test_parses_valid_fenced_json_block():
    out = parse_hypothesis_reply(VALID, source="broad")
    assert out == [Hypothesis(vuln_class="ssrf", target_hint="api.privy.io",
                               rationale="new wildcard zone", confidence=0.7,
                               source="broad")]

def test_clamps_out_of_range_confidence():
    raw = '```json\n[{"vuln_class": "xss", "target_hint": "h", "rationale": "r", "confidence": 5.0}]\n```'
    out = parse_hypothesis_reply(raw, source="specific")
    assert out[0].confidence == 1.0

def test_malformed_json_returns_empty_list():
    assert parse_hypothesis_reply("not json at all", source="broad") == []

def test_missing_fenced_block_returns_empty_list():
    assert parse_hypothesis_reply("no code fence here", source="broad") == []

def test_entry_missing_required_field_is_skipped_not_fatal():
    raw = '```json\n[{"vuln_class": "xss"}, {"vuln_class": "ssrf", "target_hint": "h", "rationale": "r", "confidence": 0.5}]\n```'
    out = parse_hypothesis_reply(raw, source="specific")
    assert len(out) == 1
    assert out[0].vuln_class == "ssrf"

def test_unrecognized_vuln_class_passes_through_lowercased():
    raw = '```json\n[{"vuln_class": "Totally-New-Class", "target_hint": "h", "rationale": "r", "confidence": 0.5}]\n```'
    out = parse_hypothesis_reply(raw, source="broad")
    assert out[0].vuln_class == "totally-new-class"
```

- [ ] **Step 2: Run tests, confirm failure**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_hypothesis.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `amaterasu/scout/hypothesis.py`**

`@dataclass class Hypothesis: vuln_class: str; target_hint: str; rationale: str;
confidence: float; source: str`. `parse_hypothesis_reply(raw, *, source, elog=None,
caller="hypothesis") -> list[Hypothesis]`: extract the first ```` ```json ... ``` ````
fenced block via regex (mirror `dispatch.extract_json()`'s approach — reuse it if its
signature fits a list-shaped payload, otherwise a local equivalent regex); on no
match or `json.loads` failure, return `[]` (never raise). For each element of the
parsed list: skip (don't raise) if `vuln_class`/`target_hint`/`rationale` keys are
missing; `confidence = max(0.0, min(1.0, float(entry.get("confidence", 0.0))))`;
`vuln_class = vuln_catalog.normalize_vuln_class(entry["vuln_class"], elog=elog,
caller=caller)`; build the `Hypothesis` with `source=source`.

- [ ] **Step 4: Run tests, confirm pass**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_hypothesis.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/scout/hypothesis.py amaterasu/scout/tests/test_hypothesis.py
git commit -m "feat(scout): add Hypothesis output contract + validated parser"
```

---

### Task 5: Hypothesis roles + CLI (rank, apexes, hypothesize)

**Files:**
- Create: `amaterasu/scout/roles.py`
- Create: `amaterasu/scout/cli.py`
- Test: `amaterasu/scout/tests/test_roles.py`
- Test: `amaterasu/scout/tests/test_cli.py`

**Interfaces:**
- Consumes: `Hypothesis`/`parse_hypothesis_reply` (Task 4), `rank_programs` (Task 3),
  `list_apexes` (Task 2), `RealHackerOneClient` (Task 2), an `LLMProvider`-shaped
  `provider` (existing `agent/provider.py` Protocol — same `.complete(prompt, model=
  ...)` shape every other phase already uses).
- Produces: `broad_hypothesis(program: str, *, provider, context: dict) ->
  list[Hypothesis]`, `specific_hypothesis(program: str, *, provider, context: dict)
  -> list[Hypothesis]`, CLI entry points `rank`, `apexes`, `hypothesize`.
- `hypothesize` writes `targets/<apex>/hypothesis.json`:
  `{"program": str, "apex": str, "generated_at": "<ISO8601>",
  "hypotheses": [asdict(h) for h in broad + specific]}`.

- [ ] **Step 1: Write failing tests for `roles.py`**

```python
# amaterasu/scout/tests/test_roles.py
from amaterasu.scout.roles import broad_hypothesis, specific_hypothesis

class FakeProvider:
    def __init__(self, reply): self.reply = reply
    def complete(self, prompt, model=None, **kw): return self.reply

VALID_REPLY = '```json\n[{"vuln_class": "ssrf", "target_hint": "api.privy.io", "rationale": "new zone", "confidence": 0.6}]\n```'

def test_broad_hypothesis_tags_source():
    out = broad_hypothesis("privy", provider=FakeProvider(VALID_REPLY), context={})
    assert out and out[0].source == "broad"

def test_specific_hypothesis_tags_source():
    out = specific_hypothesis("privy", provider=FakeProvider(VALID_REPLY), context={})
    assert out and out[0].source == "specific"

def test_malformed_reply_yields_empty_list_not_exception():
    out = broad_hypothesis("privy", provider=FakeProvider("garbage"), context={})
    assert out == []
```

- [ ] **Step 2: Run tests, confirm failure**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_roles.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `amaterasu/scout/roles.py`**

`broad_hypothesis(program, *, provider, context) -> list[Hypothesis]`: build a prompt
asking for 2-3 theses on under-tested scope/history for `program` (the `context` dict
carries whatever scope text / prior-apex summary / Ledger history the caller already
assembled — this function does not fetch that itself, keeping it a pure prompt+parse
seam, consistent with `provider` injection elsewhere), call
`provider.complete(prompt, model=...)`, pass the reply to
`parse_hypothesis_reply(reply, source="broad")`. `specific_hypothesis(program, *,
provider, context)` is the same shape, prompted for stack/fingerprint-driven class
guesses, `source="specific"`. Neither function raises if `provider.complete` itself
raises — catch and return `[]` (mirrors Hypothesis's own fail-safe contract; a dead
provider must not crash the hypothesize CLI).

- [ ] **Step 4: Run tests, confirm pass**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_roles.py -v`
Expected: PASS

- [ ] **Step 5: Write failing tests for `cli.py`**

```python
# amaterasu/scout/tests/test_cli.py
import json
from amaterasu.scout.cli import main

class FakeProvider:
    def __init__(self, reply): self.reply = reply
    def complete(self, prompt, model=None, **kw): return self.reply

VALID_REPLY = '```json\n[{"vuln_class": "ssrf", "target_hint": "api.privy.io", "rationale": "r", "confidence": 0.6}]\n```'

def test_hypothesize_writes_sidecar_file(tmp_path, monkeypatch):
    targets_dir = tmp_path / "targets"
    monkeypatch.setattr("amaterasu.scout.cli._build_provider",
                         lambda: FakeProvider(VALID_REPLY))
    main(["hypothesize", "privy", "privy.io", "--targets-dir", str(targets_dir)])
    out = json.loads((targets_dir / "privy.io" / "hypothesis.json").read_text())
    assert out["program"] == "privy"
    assert out["apex"] == "privy.io"
    assert len(out["hypotheses"]) == 2  # broad + specific, 1 each from the fake reply

def test_apexes_prints_scope_list(capsys, monkeypatch):
    class FakeClient:
        def get_program_stats(self, h): return {}
        def get_program_policy(self, h):
            return {"scopes": [{"identifier": "privy.io", "type": "URL",
                                 "bounty_eligible": True}]}
    monkeypatch.setattr("amaterasu.scout.cli._build_client", lambda: FakeClient())
    main(["apexes", "privy"])
    assert "privy.io" in capsys.readouterr().out
```

- [ ] **Step 6: Run tests, confirm failure**

Run: `cd amaterasu && python3 -m pytest scout/tests/test_cli.py -v`
Expected: FAIL

- [ ] **Step 7: Implement `amaterasu/scout/cli.py`**

`main(argv=None)` with subcommands: `rank --programs <name...> [--ledger-path P]`
(loads ledger via `ledger.store.load_ledger`, calls `rank_programs` with
`_build_client()`/`search_core`, prints a table); `apexes <program>` (calls
`list_apexes(program, client=_build_client())`, prints identifier/type/bounty_eligible
per line); `hypothesize <program> <apex> [--targets-dir P]` (calls
`broad_hypothesis`/`specific_hypothesis` with `provider=_build_provider()` and an
empty/minimal `context` dict — enriching `context` from real scope/fingerprint data is
explicitly left to a follow-up per the spec's non-goals — writes the sidecar JSON to
`<targets-dir>/<apex>/hypothesis.json`, creating the apex directory if needed).
`_build_client()` returns `h1_client.RealHackerOneClient()`; `_build_provider()`
returns the real `agent.provider.ClaudeCodeProvider()` (or whatever the existing
default-provider factory is named — **left to the builder**: match
`orchestrator.py`'s existing provider-construction call exactly rather than
duplicating its logic). Both are thin, monkeypatchable module-level functions (as the
tests assume) specifically so tests never construct a real provider or hit a real
network.

- [ ] **Step 8: Run tests, confirm pass**

Run: `cd amaterasu && python3 -m pytest scout/tests -v`
Expected: PASS (full scout suite)

- [ ] **Step 9: Run the full new-package suite + confirm nothing else broke**

Run: `cd amaterasu && CUDA_VISIBLE_DEVICES="" HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 python3 -m pytest ledger/tests scout/tests agent/tests/test_hackerone_mcp.py --timeout=90`
Expected: PASS, zero failures

- [ ] **Step 10: Commit**

```bash
git add amaterasu/scout/roles.py amaterasu/scout/cli.py amaterasu/scout/tests/test_roles.py amaterasu/scout/tests/test_cli.py
git commit -m "feat(scout): add hypothesis roles + rank/apexes/hypothesize CLI"
```

---

## Self-Review Notes

- **Spec coverage:** G1 (Ledger) → Task 1. G2 (Scout ranking + Ledger down-weight) →
  Tasks 2-3. G3 (Hypothesis, broad + specific) → Tasks 4-5. G4 (no gate bypass) is
  structural — no task touches `scope_gate.py`/`validate.py`, enforced by Global
  Constraints. The apex-enumeration resolution (`get_program_policy`) is Task 2.
- **Review Focus coverage:** unknown-program error → Task 3's
  `test_score_program_missing_program_reports_error_not_crash`; unrecognized
  `vuln_class` → Task 4's `test_unrecognized_vuln_class_passes_through_lowercased`;
  malformed LLM reply → Task 4's `test_malformed_json_returns_empty_list` + Task 5's
  `test_malformed_reply_yields_empty_list_not_exception`; duplicate Ledger id → Task
  1's `test_add_record_duplicate_id_raises`; empty `scopes` → Task 2's
  `test_list_apexes_empty_scopes_returns_empty_list`.
- **Left to the builder, named explicitly (not silent gaps):** exact
  `payout_score`/`under_scanned_score` normalization constants (Task 3, flagged
  in-line); which existing `agent/provider.py` factory function `_build_provider`
  should call (Task 5, flagged in-line); whether `dispatch.extract_json()` is reused
  as-is for the fenced-block extraction in Task 4 or a local equivalent is written
  (its exact signature wasn't verified against this list-shaped payload before
  writing this plan).
