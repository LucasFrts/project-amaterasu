# Agentic Swarm S0 — Collaboration Substrate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give amaterasu a same-host, multi-process collaboration substrate — an append-only discovery bus, decentralized atomic claim/lease, cross-owner finding rollup, and a scope-gated message drain — so multiple terminals/orchestrators can work one target concurrently without corrupting state or colliding on work.

**Architecture:** New leaf modules (`agent/swarm_bus.py`, `agent/swarm_claim.py`) that are pure, injectable, and depend on nothing in the orchestrator. The bus is an append-only JSONL sibling file (`swarm-bus.jsonl`) in the apex dir, written one small record per `O_APPEND` `write()`. Claims are atomic `os.replace()` renames of per-item lease files on the same local filesystem, carrying TTL + fencing token, with a reaper for expiry. Two small integration seams: `Apex.rollup()` merges bus `finding` records (deduped by fingerprint); the hunt-boundary drain reads bus `message` records (scope-gated, fail-closed) alongside the existing `directives.jsonl` drain. Intra-run operators stay in-process threads (unchanged `run_wave`); the substrate is only for cross-process/terminal collaboration.

**Tech Stack:** Python 3, stdlib only (`os`, `json`, `time`, `errno`, `socket`); pytest. No new deps.

**Spec:** `docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md` (§6, §10 S0, §11b, §11c Q1/Q5/Q6).

## Global Constraints

- Same-host only; local filesystem only (never NFS/SMB — append is simulated/racy there). (§11b)
- Bus records: one JSON object per line, written in a **single `write()`** call on a fd opened `O_APPEND`; keep each record **< 4096 bytes** (PIPE_BUF) so concurrent appends never interleave on a local FS. Truncate/elide oversized fields to stay under the cap. (§11b)
- Claims: atomic `os.replace()` on the same filesystem; lease carries a **TTL** and a monotonic **fencing token**; an owner re-checks its lease before committing; a **reaper** clears expired/orphaned claims. (§11b)
- Deterministic code only — no LLM in any S0 module. (spec Design Philosophy)
- All external deps injectable; every module usable under `--mock` and in tests without a network. (spec §Architecture)
- Fail-closed: a message/tool-request for an out-of-scope host is never dispatched (reuse the existing `gate.allows(host)` pattern). (§9, §11c Q5)
- Nothing in S0 may change `run_wave`/intra-run threading or the single-process deterministic merge. (§11c Q1)

## Review Focus

- **Oversized bus record (> PIPE_BUF):** a `discovery`/`message` whose payload exceeds 4096 B must be elided to stay atomic, not written raw (raw risks interleave + corrupt lines). → pinned in Task 1.
- **Partial/corrupt line on read:** a reader scanning the bus while a writer appends must skip a trailing partial/garbage line, not raise. → pinned in Task 1.
- **Lease race:** two owners calling `claim()` on the same key at the same instant must yield **exactly one** winner; the loser gets `None`. → pinned in Task 2.
- **Zombie writer after TTL:** an owner whose lease expired and was reaped+reclaimed by another must fail its pre-commit fencing check (stale token). → pinned in Task 2.
- **Cross-owner dedup:** the same finding (same fingerprint) emitted by two owners must appear **once** in `rollup()`. → pinned in Task 3.

---

### Task 1: Discovery bus (`agent/swarm_bus.py`)

**Files:**
- Create: `agent/swarm_bus.py`
- Test: `agent/tests/test_swarm_bus.py`

**Interfaces:**
- Produces:
  - `owner_id() -> str` — stable per-process id: `f"{socket.gethostname()}-{os.getpid()}-{_BOOT_NONCE}"` (`_BOOT_NONCE` = 6-hex random, module-load-time).
  - `BUS_FILE = "swarm-bus.jsonl"`.
  - `emit(apex_dir: str | Path, kind: str, detail: dict, *, owner: str | None = None) -> dict` — builds a record `{"id","ts","owner","kind","detail"}` (id = 12-hex random, ts = `time.time()`), JSON-serializes, elides `detail` if the line would reach `MAX_RECORD_BYTES = 4000`, appends it with one `os.write()` to an `O_APPEND` fd, returns the record.
  - `read(apex_dir, kinds: set[str] | None = None, *, since_ts: float = 0.0) -> list[dict]` — reads the bus, `json.loads` per line, **skips** lines that fail to parse (partial/corrupt), filters by `kinds` and `ts > since_ts`, returns in file order.
  - `MAX_RECORD_BYTES = 4000`.

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_swarm_bus.py
import json, os, threading
from amaterasu.agent import swarm_bus as sb

def test_emit_then_read_roundtrip(tmp_path):
    r = sb.emit(tmp_path, "discovery", {"url": "https://x/api", "class": "idor"})
    got = sb.read(tmp_path, kinds={"discovery"})
    assert len(got) == 1
    assert got[0]["id"] == r["id"] and got[0]["detail"]["class"] == "idor"
    assert got[0]["owner"] == sb.owner_id()

def test_read_filters_by_kind_and_since(tmp_path):
    a = sb.emit(tmp_path, "discovery", {"n": 1})
    b = sb.emit(tmp_path, "message", {"n": 2})
    assert [r["detail"]["n"] for r in sb.read(tmp_path, kinds={"message"})] == [2]
    assert [r["detail"]["n"] for r in sb.read(tmp_path, since_ts=a["ts"])] == [2]

def test_oversized_detail_is_elided_not_raw(tmp_path):
    sb.emit(tmp_path, "discovery", {"blob": "A" * 10000})
    raw = (tmp_path / sb.BUS_FILE).read_text().splitlines()
    assert len(raw) == 1 and len(raw[0].encode()) < sb.MAX_RECORD_BYTES
    rec = json.loads(raw[0])
    assert rec["detail"].get("elided") is True

def test_read_skips_corrupt_trailing_line(tmp_path):
    sb.emit(tmp_path, "discovery", {"ok": 1})
    with open(tmp_path / sb.BUS_FILE, "a") as fh:
        fh.write('{"partial": ')   # no newline, no close
    got = sb.read(tmp_path, kinds={"discovery"})
    assert len(got) == 1 and got[0]["detail"]["ok"] == 1

def test_concurrent_appends_no_interleave(tmp_path):
    def worker(k):
        for i in range(50):
            sb.emit(tmp_path, "discovery", {"k": k, "i": i})
    ts = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    lines = (tmp_path / sb.BUS_FILE).read_text().splitlines()
    assert len(lines) == 400
    for ln in lines:            # every line is a complete, parseable record
        json.loads(ln)
```

- [ ] **Step 2: Run to verify they fail**

Run: `python3 -m pytest agent/tests/test_swarm_bus.py -q`
Expected: FAIL (module `swarm_bus` not found).

- [ ] **Step 3: Implement `agent/swarm_bus.py`**

Open the fd once per `emit` with `os.open(path, os.O_WRONLY|os.O_CREAT|os.O_APPEND, 0o644)` and write `line.encode()` (line = `json.dumps(record, ensure_ascii=False) + "\n"`) in a single `os.write()`, then `os.close()`. For elision: if the serialized line ≥ `MAX_RECORD_BYTES`, replace `detail` with `{"elided": True, "kind_hint": <orig keys>}` and re-serialize. `read` opens in text mode, iterates lines, `try/except (ValueError)` per line to skip partials.

- [ ] **Step 4: Run to verify pass**

Run: `python3 -m pytest agent/tests/test_swarm_bus.py -q`
Expected: PASS (5 tests).

- [ ] **Step 5: Commit**

```bash
git add agent/swarm_bus.py agent/tests/test_swarm_bus.py
git commit -m "feat(agent): swarm discovery bus — append-only O_APPEND JSONL, atomic small records"
```

---

### Task 2: Claim / lease (`agent/swarm_claim.py`)

**Files:**
- Create: `agent/swarm_claim.py`
- Test: `agent/tests/test_swarm_claim.py`

**Interfaces:**
- Consumes: `swarm_bus.owner_id` (for default owner).
- Produces:
  - `@dataclass Claim: key: str; owner: str; token: int; expires_at: float`.
  - `claim(apex_dir, key: str, *, owner: str | None = None, ttl: float = 300.0, now: float | None = None) -> Claim | None` — atomically create `claims/<safe(key)>.lease` via write-to-tmp + `os.replace` only if absent OR the existing lease is expired (reap); returns a `Claim` with an incremented fencing `token`, or `None` if a live lease is held by another owner.
  - `renew(apex_dir, claim: Claim, *, ttl=300.0, now=None) -> Claim | None` — extend if still owner+token current, else `None`.
  - `release(apex_dir, claim: Claim) -> None` — remove the lease file iff owner+token match.
  - `is_live(apex_dir, key, *, now=None) -> bool`.
  - `reap_expired(apex_dir, *, now=None) -> int` — delete expired lease files, return count.
  - `verify(apex_dir, claim: Claim, *, now=None) -> bool` — pre-commit fencing check: True iff the on-disk lease still matches `claim.owner` AND `claim.token` AND not expired.

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_swarm_claim.py
from amaterasu.agent import swarm_claim as sc

def test_claim_then_second_owner_blocked(tmp_path):
    a = sc.claim(tmp_path, "https://x||idor", owner="A", ttl=300, now=1000)
    assert a is not None and a.owner == "A"
    b = sc.claim(tmp_path, "https://x||idor", owner="B", ttl=300, now=1001)
    assert b is None

def test_expired_lease_reclaimed_with_higher_token(tmp_path):
    a = sc.claim(tmp_path, "k", owner="A", ttl=100, now=1000)
    b = sc.claim(tmp_path, "k", owner="B", ttl=100, now=1200)   # A expired
    assert b is not None and b.owner == "B" and b.token > a.token

def test_verify_fails_for_zombie_after_reclaim(tmp_path):
    a = sc.claim(tmp_path, "k", owner="A", ttl=100, now=1000)
    sc.claim(tmp_path, "k", owner="B", ttl=100, now=1200)       # reclaimed
    assert sc.verify(tmp_path, a, now=1250) is False            # A is a zombie

def test_release_frees_key(tmp_path):
    a = sc.claim(tmp_path, "k", owner="A", ttl=300, now=1000)
    sc.release(tmp_path, a)
    assert sc.claim(tmp_path, "k", owner="B", ttl=300, now=1001) is not None

def test_concurrent_claim_exactly_one_winner(tmp_path):
    import threading
    wins = []
    def go(o):
        c = sc.claim(tmp_path, "k", owner=o, ttl=300, now=1000)
        if c: wins.append(o)
    ts = [threading.Thread(target=go, args=(f"o{i}",)) for i in range(16)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert len(wins) == 1

def test_reap_expired_counts(tmp_path):
    sc.claim(tmp_path, "k1", owner="A", ttl=50, now=1000)
    sc.claim(tmp_path, "k2", owner="A", ttl=50, now=1000)
    assert sc.reap_expired(tmp_path, now=2000) == 2
```

- [ ] **Step 2: Run to verify they fail**

Run: `python3 -m pytest agent/tests/test_swarm_claim.py -q`
Expected: FAIL (module not found).

- [ ] **Step 3: Implement `agent/swarm_claim.py`**

Atomicity primitive for first-claim: write the lease to a unique tmp file, then `os.link(tmp, lease_path)` (fails with `FileExistsError` if held) — `os.link` is atomic and reveals the race winner; on `FileExistsError`, read the existing lease, reap-if-expired then retry once, else return `None`. The fencing `token` is `prev_token + 1` (read from the reaped lease, else 0). Store the lease file as JSON `{"owner","token","expires_at"}`. `safe(key)` = url-safe hash (`hashlib.sha1(key).hexdigest()[:16]`) to avoid path issues. `now` defaults to `time.time()` when `None` (injectable clock for tests).

- [ ] **Step 4: Run to verify pass**

Run: `python3 -m pytest agent/tests/test_swarm_claim.py -q`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add agent/swarm_claim.py agent/tests/test_swarm_claim.py
git commit -m "feat(agent): decentralized claim/lease — atomic os.link, TTL + fencing token + reaper"
```

---

### Task 3: Cross-owner finding rollup (`agent/blackboard.py`)

**Files:**
- Modify: `agent/blackboard.py` (`Apex.rollup`)
- Test: `agent/tests/test_swarm_rollup.py`

**Interfaces:**
- Consumes: `swarm_bus.read` (kind `finding`), the existing finding fingerprint/dedup used by `confirm` (`is_duplicate_finding`).
- Produces: `Apex.rollup()` additionally folds bus `finding` records into `apex.state["confirmed"]`, deduped by the same fingerprint, tagged with their `owner`. An operator emits one via `swarm_bus.emit(apex_dir, "finding", {<confirmed finding dict>})` on confirm (wired minimally here; full operator wiring is S1).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_swarm_rollup.py
from amaterasu.agent import swarm_bus as sb
from amaterasu.agent.blackboard import Apex

def test_rollup_folds_bus_findings_deduped(tmp_path):
    apex = Apex(str(tmp_path), "x.com")        # match the real ctor
    f = {"vuln_class": "idor", "poc": "GET /api/u/2", "host": "x.com", "title": "IDOR"}
    sb.emit(tmp_path, "finding", f)
    sb.emit(tmp_path, "finding", f)            # duplicate from another owner
    apex.rollup()
    idors = [c for c in apex.state["confirmed"] if c.get("vuln_class") == "idor"]
    assert len(idors) == 1
```

- [ ] **Step 2: Run to verify it fails**

Run: `python3 -m pytest agent/tests/test_swarm_rollup.py -q`
Expected: FAIL (bus findings not folded; list empty or ctor mismatch — adjust the test's `Apex(...)` call to the real signature discovered at implement time, keeping the assertion).

- [ ] **Step 3: Implement the merge in `Apex.rollup()`**

After the existing subdomain aggregation, call `swarm_bus.read(self.dir, kinds={"finding"})`; for each, build the same fingerprint key the existing dedup uses (`is_duplicate_finding` against `apex.state["confirmed"]`), and append only if new, tagging `source="bus"` and keeping `owner`. Import `swarm_bus` lazily inside the method to avoid import cycles. Do not change the existing subdomain path.

- [ ] **Step 4: Run to verify pass**

Run: `python3 -m pytest agent/tests/test_swarm_rollup.py agent/tests/test_blackboard.py -q`
Expected: PASS (new test + existing blackboard tests still green).

- [ ] **Step 5: Commit**

```bash
git add agent/blackboard.py agent/tests/test_swarm_rollup.py
git commit -m "feat(agent): rollup folds cross-owner bus findings, deduped by fingerprint"
```

---

### Task 4: Scope-gated bus message drain (`agent/swarm_bus.py` + orchestrator seam)

**Files:**
- Modify: `agent/swarm_bus.py` (add `drain_messages`)
- Modify: `agent/orchestrator.py` (hunt-boundary drain, next to the existing `directives` drain ~`orchestrator.py:1458-1481`)
- Test: `agent/tests/test_swarm_message_drain.py`

**Interfaces:**
- Consumes: `swarm_bus.read` (kind `message`), a scope predicate `allows(host) -> bool` (the orchestrator passes `gate.allows`).
- Produces:
  - `drain_messages(apex_dir, allows, *, since_ts=0.0) -> tuple[list[dict], list[dict]]` — returns `(accepted, rejected)`; a message with a `seed_host` is accepted only if `allows(seed_host)` is truthy (fail-closed: missing host ⇒ rejected), mirroring the directives drain. Pure function; the orchestrator applies accepted messages exactly as it applies directives (bump `suspected`).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_swarm_message_drain.py
from amaterasu.agent import swarm_bus as sb

def test_drain_messages_fail_closed(tmp_path):
    sb.emit(tmp_path, "message", {"seed_host": "in.x.com", "suspected": ["idor"]})
    sb.emit(tmp_path, "message", {"seed_host": "evil.com", "suspected": ["rce"]})
    sb.emit(tmp_path, "message", {"suspected": ["xss"]})          # no host
    acc, rej = sb.drain_messages(tmp_path, lambda h: h == "in.x.com")
    assert [m["detail"]["seed_host"] for m in acc] == ["in.x.com"]
    assert len(rej) == 2
```

- [ ] **Step 2: Run to verify it fails**

Run: `python3 -m pytest agent/tests/test_swarm_message_drain.py -q`
Expected: FAIL (`drain_messages` not defined).

- [ ] **Step 3: Implement `drain_messages` + wire the orchestrator seam**

Implement the pure `drain_messages` in `swarm_bus.py`. In `orchestrator.py`, immediately after the existing `directives_mod.pending(...)` loop (guarded by `if "hunt" in phases`), call `sb.drain_messages(apex.dir, gate.allows)`, and for each accepted message apply its `suspected` via the same `sd.set_suspected(apply_directive_to_suspected(...))` path the directives use; emit a `rejected` bus record for each rejected (audit). Track `since_ts` in run state so messages drain once (reuse the state dict; a monotonic `last_msg_ts`).

- [ ] **Step 4: Run to verify pass**

Run: `python3 -m pytest agent/tests/test_swarm_message_drain.py -q` then `python3 -m pytest agent/tests/test_orchestrator.py -q -k "drain or directive or phase"`
Expected: PASS (new test; orchestrator smoke still green).

- [ ] **Step 5: Commit**

```bash
git add agent/swarm_bus.py agent/orchestrator.py agent/tests/test_swarm_message_drain.py
git commit -m "feat(agent): scope-gated bus message drain at hunt boundary (fail-closed)"
```

---

## Notes for the executor

- Tasks 1 and 2 are **independent new leaf modules** (no shared file) → they may be built in parallel by two subagents. Tasks 3 and 4 touch existing files (`blackboard.py`, `orchestrator.py`) and depend on Task 1 → build them **after** Task 1, and **sequentially** (both near the same orchestrator region / blackboard). Commit scoped to the explicit paths listed in each task (no `git add -A`).
- After all four, run the fuller gate: `python3 -m pytest agent/tests -q --timeout=150` and record the count.
- S0 ships behind no flag — it is dormant until S1 instantiates operators that claim/emit. The only live integration (Task 3 rollup read, Task 4 message drain) is a no-op when the bus file is absent.
