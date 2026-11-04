import json
import threading
import time
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import pytest

from amaterasu.agent.telemetry import EventLog, compute_health, parse_events, host_health, host_phase


def _write_lines(path, lines):
    path.write_text("\n".join(json.dumps(l) for l in lines) + "\n")


def test_emit_writes_one_jsonl_line(tmp_path):
    log = EventLog(tmp_path)
    log.emit("phase_change", host="api.t.com", phase="hunt",
              detail={"old": "triage", "new": "hunt"})

    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["type"] == "phase_change"
    assert rec["host"] == "api.t.com"
    assert rec["phase"] == "hunt"
    assert rec["detail"] == {"old": "triage", "new": "hunt"}
    assert "ts" in rec and rec["ts"].endswith("Z")


def test_concurrent_emit_never_interleaves(tmp_path):
    log = EventLog(tmp_path)
    log.note_position(phase="hunt", host="x.t.com")
    log.start_heartbeat(interval=0.05)
    for _ in range(20):
        log.emit("decision", detail={"action": "noop"})
        time.sleep(0.01)
    log.stop_heartbeat()

    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    assert len(lines) >= 20  # at least the 20 decisions, plus some heartbeats
    for line in lines:
        rec = json.loads(line)  # raises if a line is corrupt/interleaved
        assert rec["type"] in {"decision", "heartbeat"}


def test_note_position_host_set_kept_and_cleared(tmp_path):
    log = EventLog(tmp_path)
    log.note_position(host="api.t.com")
    assert log._current_host == "api.t.com"
    # phase-only call must NOT wipe the host (that's the sentinel's whole point)
    log.note_position(phase="hunt")
    assert log._current_host == "api.t.com"
    assert log._current_phase == "hunt"
    # explicit None clears back to global
    log.note_position(host=None)
    assert log._current_host is None


def test_note_position_agent_id_and_parent_set_kept_and_cleared(tmp_path):
    """agent_id/parent use the same _UNSET sentinel as host WITHIN one thread
    (an omitted kwarg leaves it unchanged), but unlike host they are NOT sticky
    across the run: the identity belongs to one dispatched lead and is dropped
    by `clear_agent_identity()` when that lead ends."""
    log = EventLog(tmp_path)
    log.note_position(agent_id="hunt:api.t.com:1", parent="d1")
    assert log._current_agent_id == "hunt:api.t.com:1"
    assert log._current_parent_id == "d1"
    # phase-only call must NOT wipe either (same sentinel point as host)
    log.note_position(phase="hunt")
    assert log._current_agent_id == "hunt:api.t.com:1"
    assert log._current_parent_id == "d1"
    log.note_position(agent_id=None, parent=None)
    assert log._current_agent_id is None
    assert log._current_parent_id is None
    # the lead-end clear is the supported way to say the same thing
    log.note_position(agent_id="hunt:api.t.com:2", parent="d2")
    log.clear_agent_identity()
    assert log._current_agent_id is None
    assert log._current_parent_id is None
    # ... and it leaves phase/host alone: only the agent identity is this short-lived
    log.note_position(host="api.t.com", phase="hunt")
    log.note_position(agent_id="hunt:api.t.com:3", parent="d3")
    log.clear_agent_identity()
    assert log._current_host == "api.t.com"
    assert log._current_phase == "hunt"


def test_agent_identity_is_thread_isolated(tmp_path):
    """Two threads setting the identity on ONE EventLog must not see each
    other's value -- this is what keeps a HUNT_WAVE_WIDTH-wide wave from
    stamping every lead's llm_call* events with the last writer's agent_id."""
    log = EventLog(tmp_path)
    log.note_position(agent_id="main:0", parent="d0")
    seen: dict[str, tuple] = {}
    gate = threading.Barrier(3)

    def worker(n: int):
        log.note_position(agent_id=f"hunt:h:{n}", parent=f"d{n}")
        gate.wait(timeout=5)          # both threads have now written
        seen[f"w{n}"] = (log._current_agent_id, log._current_parent_id)

    ts = [threading.Thread(target=worker, args=(i,)) for i in (1, 2)]
    for t in ts:
        t.start()
    gate.wait(timeout=5)
    for t in ts:
        t.join(timeout=5)

    assert seen["w1"] == ("hunt:h:1", "d1")
    assert seen["w2"] == ("hunt:h:2", "d2")
    # the owning thread's own value survived both workers untouched
    assert (log._current_agent_id, log._current_parent_id) == ("main:0", "d0")


def test_health_done_when_session_end_reason_done(tmp_path):
    events = tmp_path / "events.jsonl"
    _write_lines(events, [
        {"ts": "2026-06-18T10:00:00Z", "type": "session_start", "host": None, "phase": None, "detail": {}},
        {"ts": "2026-06-18T10:05:00Z", "type": "session_end", "host": None, "phase": None, "detail": {"reason": "done"}},
    ])
    assert compute_health(events) == "done"


def test_health_crashed_when_heartbeat_stale(tmp_path):
    events = tmp_path / "events.jsonl"
    stale_ts = (datetime.now(timezone.utc) - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _write_lines(events, [
        {"ts": stale_ts, "type": "heartbeat", "host": "x.t.com", "phase": "hunt", "detail": {}},
    ])
    assert compute_health(events) == "crashed"


def test_health_running_when_heartbeat_fresh(tmp_path):
    events = tmp_path / "events.jsonl"
    fresh_ts = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _write_lines(events, [
        {"ts": fresh_ts, "type": "heartbeat", "host": "x.t.com", "phase": "hunt", "detail": {}},
    ])
    assert compute_health(events) == "running"


def test_health_token_exhausted_on_recent_limit_hit(tmp_path):
    events = tmp_path / "events.jsonl"
    fresh_ts = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _write_lines(events, [
        {"ts": fresh_ts, "type": "limit_hit", "host": None, "phase": "hunt", "detail": {"marker": "usage limit"}},
    ])
    assert compute_health(events) == "token-exhausted"


def test_health_idle_when_no_events_file(tmp_path):
    assert compute_health(tmp_path / "missing-events.jsonl") == "idle"


def test_health_error_session_end_treated_as_idle(tmp_path):
    events = tmp_path / "events.jsonl"
    _write_lines(events, [
        {"ts": "2026-06-18T10:00:00Z", "type": "session_end", "host": None, "phase": None, "detail": {"reason": "error"}},
    ])
    assert compute_health(events) == "idle"


def test_health_crashed_on_malformed_json_last_line(tmp_path):
    """Truncated/malformed JSON on the last line should return 'crashed', not raise."""
    events = tmp_path / "events.jsonl"
    # Write a well-formed line, then a truncated one
    events.write_text('{"ts": "2026-06-18T10:00:00Z", "type": "heartbeat", "host": "x.t.com", "phase": "hunt", "detail": {}}\n'
                      '{"ts": "2026-06-18T10:01:00Z", "type": "phase_change"')
    # Should not raise JSONDecodeError; should return "crashed"
    assert compute_health(events) == "crashed"


def test_health_crashed_on_missing_type_field(tmp_path):
    """A record missing the 'type' field should return 'crashed', not raise KeyError."""
    events = tmp_path / "events.jsonl"
    _write_lines(events, [
        {"ts": "2026-06-18T10:00:00Z", "type": "heartbeat", "host": "x.t.com", "phase": "hunt", "detail": {}},
        {"ts": "2026-06-18T10:01:00Z", "host": "x.t.com", "phase": "hunt", "detail": {}},  # missing "type"
    ])
    assert compute_health(events) == "crashed"


def test_health_tolerates_null_detail_in_session_end(tmp_path):
    """A session_end with detail=null should not raise KeyError on .get('reason')."""
    events = tmp_path / "events.jsonl"
    _write_lines(events, [
        {"ts": "2026-06-18T10:00:00Z", "type": "session_start", "host": None, "phase": None, "detail": {}},
        {"ts": "2026-06-18T10:05:00Z", "type": "session_end", "host": None, "phase": None, "detail": None},
    ])
    # detail is null, so reason is not "done" → should return "idle", not raise
    assert compute_health(events) == "idle"


@pytest.mark.parametrize("bad_detail", ["pwn", [1, 2], 7])
def test_health_tolerates_non_dict_detail_in_session_end(tmp_path, bad_detail):
    """Task 7 Ruling 1: a `detail` that is a str/list/int on a `session_end`
    line must not raise. `detail = last.get("detail") or {}` followed by
    `detail.get(...)` raises `AttributeError: '<type>' object has no
    attribute 'get'` for any non-dict, truthy `detail` -- `or {}` only
    substitutes a falsy value (None, "", [], 0), so a non-empty string or
    list sails through untouched into the `.get()` call two lines down.
    This is the ONLY live caller of `compute_health_from` today
    (`amaterasu.agent.tui.home.brief.build_brief`), so a torn/hand-edited
    events.jsonl line of exactly this shape crashes the Home screen brief
    instead of rendering one degraded row."""
    events = tmp_path / "events.jsonl"
    _write_lines(events, [
        {"ts": "2026-10-24T10:00:00Z", "type": "session_end", "host": None,
         "phase": None, "detail": bad_detail},
    ])
    # Not "done"/"budget_exhausted" by any reading of a non-dict detail, so
    # this must land on "idle" -- never raise.
    assert compute_health(events) == "idle"


def test_emit_does_not_raise_on_oserror(tmp_path, capsys):
    """emit() must never raise OSError (disk full, permission, etc.) — only warn to stdout."""
    log = EventLog(tmp_path)

    # Make the file itself a directory so a write attempt will fail with OSError.
    log.path.unlink(missing_ok=True)
    log.path.mkdir(parents=True, exist_ok=True)

    # Attempt to emit. Should NOT raise, should print warning to stdout.
    log.emit("test_event", host="x.t.com")

    # Verify it returned normally and printed a warning.
    captured = capsys.readouterr()
    assert "telemetry: failed to write event" in captured.out
    assert "continuing" in captured.out


def _write_events(tmp_path, recs):
    (tmp_path / "events.jsonl").write_text(
        "\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    return parse_events(tmp_path / "events.jsonl")


def test_host_phase_is_latest_host_tagged_phase(tmp_path):
    recs = _write_events(tmp_path, [
        {"id": "e0", "ts": "2026-06-29T00:00:00Z", "host": "a.x", "phase": "fingerprint", "type": "phase_change", "detail": {}},
        {"id": "e1", "ts": "2026-06-29T00:00:01Z", "host": "a.x", "phase": "hunt", "type": "decision", "detail": {}},
        {"id": "e2", "ts": "2026-06-29T00:00:02Z", "host": "b.x", "phase": "triage", "type": "phase_change", "detail": {}},
    ])
    assert host_phase(recs, "a.x") == "hunt"
    assert host_phase(recs, "b.x") == "triage"
    assert host_phase(recs, "never.x") == "init"


def test_host_health_uses_global_liveness_not_per_host_staleness(tmp_path):
    # Append-only, chronological (as in production): the last line is the most
    # recent global heartbeat. A core host last touched 60s ago must NOT show
    # crashed while the run is alive (fresh global heartbeat 1s old).
    now = datetime(2026, 6, 29, 0, 1, 0, tzinfo=timezone.utc)
    recs = _write_events(tmp_path, [
        {"id": "e0", "ts": "2026-06-29T00:00:00Z", "host": "worked-early.x", "phase": "fingerprint", "type": "phase_change", "detail": {}},
        {"id": "e1", "ts": "2026-06-29T00:00:58Z", "host": "current.x", "phase": "hunt", "type": "heartbeat", "detail": {}},
        {"id": "e2", "ts": "2026-06-29T00:00:59Z", "host": "current.x", "phase": "hunt", "type": "heartbeat", "detail": {}},
    ])
    assert host_health(recs, "worked-early.x", now=now) == "running"  # idle-but-alive, not crashed
    assert host_health(recs, "current.x", now=now) == "running"
    assert host_health(recs, "missing.x", now=now) == "idle"          # no events yet


def test_host_health_crashed_only_when_whole_run_stale(tmp_path):
    # No event of any kind for >30s -> the process itself is gone -> crashed.
    now = datetime(2026, 6, 29, 0, 2, 0, tzinfo=timezone.utc)
    recs = _write_events(tmp_path, [
        {"id": "e0", "ts": "2026-06-29T00:00:00Z", "host": "a.x", "phase": "hunt", "type": "heartbeat", "detail": {}},
    ])
    assert host_health(recs, "a.x", now=now) == "crashed"


def test_emit_assigns_monotonic_ids_and_returns_them(tmp_path):
    log = EventLog(tmp_path)
    id0 = log.emit("session_start")
    id1 = log.emit("phase_change", phase="recon", parent=id0)
    assert (id0, id1) == ("e0", "e1")
    recs = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert recs[0]["id"] == "e0" and recs[0]["parent"] is None
    assert recs[1]["id"] == "e1" and recs[1]["parent"] == "e0"


def test_emit_id_resumes_from_existing_file(tmp_path):
    EventLog(tmp_path).emit("session_start")          # writes e0
    resumed = EventLog(tmp_path)                       # new log over same file
    assert resumed.emit("heartbeat") == "e1"           # continues, not e0


def test_emit_no_id_collision_after_write_failure(tmp_path, capsys):
    """Verify that failed writes don't create id collisions when a new process starts.

    Scenario:
    1. Process 1 emits e0 successfully (on disk)
    2. Process 1 emits e1 but the write fails (make the file a directory)
    3. Process 1 emits again - should get e1 again (no increment after failure)
    4. Process 2 opens the same file and emits - should get e1 (disk has 1 line)
    5. Process 2's write of e1 should succeed

    The guarantee: no two distinct event objects share the same id on disk.
    """
    # Process 1: Emit e0 successfully
    log1 = EventLog(tmp_path)
    eid0 = log1.emit("session_start")
    assert eid0 == "e0"
    original_content = (tmp_path / "events.jsonl").read_text()
    assert original_content.count("\n") == 1

    # Process 1: Make the path a directory so the next write fails
    # This simulates an OSError during emit
    (tmp_path / "events.jsonl").unlink()
    (tmp_path / "events.jsonl").mkdir()

    # Attempt to emit e1 - should catch OSError and return an id anyway
    eid1_failed = log1.emit("test_event_1")
    assert eid1_failed == "e1"  # returned even though write failed
    capsys.readouterr()  # clear the warning message

    # Restore the file (restore original e0 content)
    (tmp_path / "events.jsonl").rmdir()
    (tmp_path / "events.jsonl").write_text(original_content)

    # Process 1: Try to emit again in same session - should get e1 again
    # (because _seq was not incremented on the failed write)
    eid1_retry = log1.emit("test_event_2")
    assert eid1_retry == "e1", "Same id should be reused after write failure"
    # This one succeeds
    assert (tmp_path / "events.jsonl").read_text().count("\n") == 2

    # Process 2: Open a new EventLog over the same file
    log2 = EventLog(tmp_path)
    # log2 should have seeded _seq from the 2 lines now on disk
    eid2 = log2.emit("new_process_event")
    assert eid2 == "e2"
    # Verify it wrote successfully
    assert (tmp_path / "events.jsonl").read_text().count("\n") == 3

    # Verify all ids on disk are unique
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    ids = [json.loads(l)["id"] for l in lines]
    assert ids == ["e0", "e1", "e2"], f"Expected monotonic ids, got {ids}"
    assert len(set(ids)) == len(ids), "All ids should be unique"


def test_last_llm_call_id_none_before_any_emitted(tmp_path):
    log = EventLog(tmp_path)
    assert log.last_llm_call_id() is None


def test_last_llm_call_id_tracks_most_recent(tmp_path):
    log = EventLog(tmp_path)
    log.emit("phase_change", detail={"old": "recon", "new": "triage"})
    first = log.emit("llm_call", detail={"model": "x"})
    assert log.last_llm_call_id() == first
    log.emit("heartbeat")
    second = log.emit("llm_call", detail={"model": "y"})
    assert log.last_llm_call_id() == second
    # a non-llm_call emitted after the last llm_call must not change the answer
    log.emit("triage_batch", host="a.x", detail={})
    assert log.last_llm_call_id() == second


class _RecordingNotifier:
    def __init__(self):
        self.calls = []

    def send(self, title, body, *, urgency):
        self.calls.append((title, body, urgency))


def test_emit_human_needed_critical_notifies(tmp_path):
    rec = _RecordingNotifier()
    log = EventLog(tmp_path, notifier=rec)
    log.emit("human_needed", detail={"reason": "token_dead", "severity": "critical"})
    assert len(rec.calls) == 1


def test_emit_human_needed_non_critical_does_not_notify(tmp_path):
    rec = _RecordingNotifier()
    log = EventLog(tmp_path, notifier=rec)
    log.emit("human_needed", detail={"reason": "x", "severity": "info"})
    assert rec.calls == []


def test_emit_confirmed_finding_notifies(tmp_path):
    rec = _RecordingNotifier()
    log = EventLog(tmp_path, notifier=rec)
    log.emit("finding", detail={"vuln_class": "sqli", "confirmed": True})
    assert len(rec.calls) == 1


def test_emit_unconfirmed_candidate_does_not_notify(tmp_path):
    rec = _RecordingNotifier()
    log = EventLog(tmp_path, notifier=rec)
    log.emit("finding", detail={"vuln_class": "sqli", "confirmed": False})
    assert rec.calls == []


def test_emit_default_notifier_is_none_and_never_shells_out(tmp_path):
    log = EventLog(tmp_path)  # no notifier passed -- back-compat default
    log.emit("finding", detail={"vuln_class": "sqli"})


def test_emit_notifier_exception_does_not_break_emit(tmp_path):
    class _Boom:
        def send(self, *a, **k):
            raise RuntimeError("boom")
    log = EventLog(tmp_path, notifier=_Boom())
    eid = log.emit("finding", detail={"vuln_class": "sqli"})
    assert eid


def test_emit_records_agent_id_and_parent(tmp_path):
    log = EventLog(tmp_path)
    root = log.emit("phase_start", phase="hunt")
    child = log.emit("tool_run", agent_id="hunt:api.example.com:1", parent=root)
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    rec = json.loads(lines[-1])
    assert child == rec["id"]
    assert rec["agent_id"] == "hunt:api.example.com:1"
    assert rec["parent"] == root


def test_emit_omits_agent_id_when_absent(tmp_path):
    # back-compat: old readers must not see a null agent_id key appear.
    log = EventLog(tmp_path)
    log.emit("recon_done")
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    rec = json.loads(lines[-1])
    assert "agent_id" not in rec


def test_next_agent_id_formats_role_host_seq(tmp_path):
    log = EventLog(tmp_path)
    assert log.next_agent_id("hunt", "api.example.com") == "hunt:api.example.com:1"
    assert log.next_agent_id("hunt", "api.example.com") == "hunt:api.example.com:2"
    # a different host starts its own sequence
    assert log.next_agent_id("hunt", "other.example.com") == "hunt:other.example.com:1"


def test_next_agent_id_is_thread_safe_no_duplicate_under_concurrency(tmp_path):
    # M1: a non-atomic get-then-set on _agent_seq would let two threads
    # both read the same counter value before either writes it back, and
    # both return the same id, silently merging two distinct agents in
    # the roster. A plain dict rarely straddles a GIL switch between its
    # `.get()` and `[key] =` in practice, so this widens the race window
    # deliberately: a dict subclass that sleeps inside `__setitem__` (the
    # write half of the get-then-set this bug was in) guarantees two
    # threads that already read the same old value both get to write
    # their (identical) new value if the surrounding code has no lock of
    # its own -- `next_agent_id` must supply that lock itself.
    import threading
    import time

    class SlowSetDict(dict):
        def __setitem__(self, *a, **kw):
            time.sleep(0.01)
            super().__setitem__(*a, **kw)

    log = EventLog(tmp_path)
    log._agent_seq = SlowSetDict(log._agent_seq)
    ids: list[str] = []
    ids_lock = threading.Lock()

    def worker():
        agent_id = log.next_agent_id("hunt", "api.example.com")
        with ids_lock:
            ids.append(agent_id)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(ids) == len(set(ids)) == 8


def test_subsystem_passes_through_agent_id(tmp_path):
    log = EventLog(tmp_path)
    log.subsystem("impact_validation", host="api.t.com", phase="validate",
                  agent_id="validate:api.t.com:1", ran=True)
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    rec = json.loads(lines[-1])
    assert rec["agent_id"] == "validate:api.t.com:1"


def test_subsystem_passes_through_parent(tmp_path):
    log = EventLog(tmp_path)
    root = log.emit("reasoning", host="api.t.com", phase="hunt")
    log.subsystem("impact_validation", host="api.t.com", phase="validate",
                  parent=root, ran=True)
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    rec = json.loads(lines[-1])
    assert rec["parent"] == root


def test_mock_run_emits_connected_agent_tree(monkeypatch, tmp_path):
    """A --mock-equivalent (FakeProvider) run over a seeded lead must give every
    dispatched hunt agent a stable agent_id and a real causal parent — the two
    fields the TUI roster/causal-tree views depend on (CLAUDE.md spec §5.1)."""
    from amaterasu.agent.orchestrator import run as _run
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent import replay as replay_mod

    # None of this test's hosts exist on the real network — default every
    # reachability probe (host-root + per-lead) to reachable, same fixture
    # test_orchestrator.py uses for its own hunt-loop tests.
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))

    class _Res:
        def __init__(self, out): self.stdout = out

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = FakeProvider([
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.9,"evidence":""}]\n```',
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl x",'
        '"proof_note":"file contents leaked",'
        '"request":"GET /x HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        '```json\n{}\n```',
    ])
    seed = [{"url": "https://api.t.com/x", "param": "q", "vuln_class": "lfi", "impact_tier": 0}]
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    apex = _run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
                provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
                seed_surface=seed, max_hunts=4)

    events = parse_events(apex.dir / "events.jsonl")
    hunts = [e for e in events if e.get("agent_id", "").startswith("hunt:")]
    assert hunts, "hunt agents must carry agent_id"
    assert all(e.get("parent") for e in hunts), "every hunt event needs a parent edge"

    # I1: the provider's own llm_call_start/llm_call events must be among
    # the agent_id-bearing hunt events too -- this is what finally lets
    # the TUI roster's thinking glyph (`◉`) appear for an agent entity,
    # not just a host entity.
    hunt_llm_events = [e for e in hunts if e["type"] in ("llm_call_start", "llm_call")]
    assert hunt_llm_events, "no llm_call* event carried a hunt agent_id"

    # the candidate above gets promoted -> a "validate" agent also dispatches
    # off the same lead; its events must carry identity too.
    validates = [e for e in events if e.get("agent_id", "").startswith("validate:")]
    assert validates, "validate agent must carry agent_id"
    assert all(e.get("parent") for e in validates), "every validate event needs a parent edge"


def test_triage_batch_dispatch_carries_agent_id(tmp_path):
    """Task 2 scope extension: the triage_batch agent (agent/triage.py's dispatch,
    tagged at its orchestrator.py call site since triage.py owns no EventLog) must
    carry a stable agent_id, same as hunt/validate above."""
    from amaterasu.agent.orchestrator import run as _run
    from amaterasu.agent.provider import FakeProvider

    class _Res:
        def __init__(self, out): self.stdout = out

    def runner_fn(tool, target):
        hosts_by_target = {"t.com": "a.t.com\nb.t.com\n"}
        return _Res(hosts_by_target.get(target, "")) if tool == "subfinder" else _Res("")

    provider = FakeProvider([
        '```json\n[{"host": "a.t.com", "suspected": []},'
        '{"host": "b.t.com", "suspected": []}]\n```',
    ])
    apex = _run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
                provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
                phases=["recon", "fingerprint", "triage"])

    events = parse_events(apex.dir / "events.jsonl")
    batches = [e for e in events if e["type"] == "triage_batch"]
    assert batches and all(e.get("agent_id", "").startswith("triage_batch:") for e in batches)
    # one agent covered both hosts -- same id on every row, not a fabricated
    # identity per host for what was really one dispatched agent.
    assert len({e["agent_id"] for e in batches}) == 1
    assert all(e.get("parent") for e in batches)   # unchanged: parent = the llm_call id


def test_cve_analyst_subsystem_carries_agent_id(tmp_path, monkeypatch):
    """Task 2 scope extension: the cve_analyst agent (agent/cve_analyst.py's
    dispatch, tagged at its orchestrator.py call site) must carry agent_id."""
    import json as _json
    from amaterasu.agent.orchestrator import run as _run
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.cve_match import _fp_products
    import amaterasu.agent.cve_match as cve_match_mod

    # fp_products is read via module attribute (cve_match_mod.fp_products(fp)),
    # not an injectable run() kwarg — patch it directly, same as the existing
    # cve_analyst wiring tests in test_orchestrator_phases.py.
    monkeypatch.setattr(cve_match_mod, "fp_products", _fp_products)

    host = "vuln.t.com"
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    sub_dir = apex_dir / host
    sub_dir.mkdir()
    (apex_dir / "state.json").write_text(_json.dumps({
        "name": "t.com", "phase": "init", "created": "2026-01-01T00:00:00Z",
        "scope": {"in": ["*.t.com"], "out": []},
        "subdomains": [{"host": host, "live": True, "tech": ["nginx"], "tier": "core"}],
        "intel": [], "confirmed": [],
    }))
    (sub_dir / "state.json").write_text(_json.dumps({
        "host": host, "phase": "init", "surface": [],
        "fingerprint": {"status_code": 200,
                        "server": {"webserver": "", "tech": [],
                                  "versions": {"nginx": "1.18.0"}},
                        "client": {"frameworks": []}, "js": {"endpoints": []}},
        "context_cves": [], "suspected": [], "tested": [], "candidates": [],
        "confirmed": [],
    }))

    provider = FakeProvider(['[{"cve_id": "CVE-2099-1", "verdict": "plausible"}]'])
    apex = _run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
                provider=provider, runner_fn=lambda tool, target: _Res(""),
                query_fn=lambda t: [], phases=["cve_analyst"])

    events = parse_events(apex.dir / "events.jsonl")
    cves = [e for e in events if e.get("type") == "subsystem"
            and e.get("detail", {}).get("name") == "cve_analyst"]
    assert cves and all(e.get("agent_id", "").startswith("cve_analyst:") for e in cves)


class _Res:
    def __init__(self, out): self.stdout = out


def test_explore_bot_dispatch_carries_agent_id_and_parent(tmp_path, monkeypatch):
    """Task 2 scope extension: explore_bot's dispatch marker + agent_id, and the
    identity forwarded into explore_host() (which perceive_think_act.run_loop
    needs to tag its own per-iteration 'explore_step' events — the signal that
    distinguishes 'thinking' from 'stalled' between browser actions)."""
    from amaterasu.agent.orchestrator import run as _run
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex_seed = Apex(tmp_path / "t.com")
    apex_seed.add_subdomain("api.t.com", live=True, tech=[])
    apex_seed.subdomain("api.t.com").set_fingerprint({"server": {"tech": ["nginx"]}})
    apex_seed.save()

    seen_kwargs = {}

    def fake_explore_host(host, *, scope_gate, provider, sd, **kw):
        seen_kwargs["agent_id"] = kw.get("agent_id")
        seen_kwargs["parent"] = kw.get("parent")
        return {"status": "completed", "surface_added": 0, "suspected_added": 0, "why": "ok"}

    monkeypatch.setattr("amaterasu.agent.explore_bot.explore_host", fake_explore_host)

    provider = FakeProvider([])
    apex = _run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
                provider=provider, runner_fn=lambda tool, target: None,
                query_fn=lambda t: [], phases=["explore_bot"])

    assert seen_kwargs["agent_id"] and seen_kwargs["agent_id"].startswith("explore_bot:")
    assert seen_kwargs["parent"]   # the dispatch marker's id

    events = parse_events(apex.dir / "events.jsonl")
    subsys = [e for e in events if e.get("type") == "subsystem"
              and e.get("detail", {}).get("name") == "explore_bot"]
    assert subsys and subsys[0]["agent_id"] == seen_kwargs["agent_id"]


def test_parse_events_drops_non_dict_lines(tmp_path):
    """Finding 6: a line that parses as valid JSON but is not an object
    (a bare scalar/list -- `"pwn"`, `[1, 2]`, `42`, `null`) must be
    dropped by `parse_events`, matching
    `amaterasu.agent.tui.home.brief._parse_events`'s own filtering.
    Without it, every reader that does `.get(...)` on a record --
    `compute_health_from` and `tui/picker.py::scan_targets` -- raises
    `AttributeError` on exactly this input."""
    events = tmp_path / "events.jsonl"
    events.write_text(
        '{"ts":"2026-10-24T10:00:00Z","type":"heartbeat"}\n'
        '"pwn"\n'
        "[1, 2]\n"
        "42\n"
        "null\n"
    )
    records = parse_events(events)
    assert records == [{"ts": "2026-10-24T10:00:00Z", "type": "heartbeat"}]


def test_compute_health_tolerates_non_dict_last_record():
    """Finding 6: `compute_health_from`'s `last.get("type")` -- one line
    above the already-guarded `detail` read -- must not raise
    `AttributeError` when the LAST record itself is a non-dict (a bare
    JSON scalar/list reached directly, bypassing `parse_events`'s own
    filter -- e.g. a caller that built the list another way)."""
    from amaterasu.agent.telemetry import compute_health_from

    for bad_last in ("pwn", [1, 2], 42, None):
        records = [{"ts": "2026-10-24T10:00:00Z", "type": "heartbeat"}, bad_last]
        # Must not raise.
        assert compute_health_from(records) in ("idle", "crashed", "running",
                                                  "token-exhausted", "done")


def test_scan_targets_survives_one_torn_events_line_in_one_target(tmp_path):
    """Finding 6, live reachability: `picker.scan_targets` iterates raw
    `parse_events` output directly (`e.get("type")`, `events[-1].get("ts")`)
    with no try/except of its own -- one torn/hand-edited line in ONE
    target's `events.jsonl` must not take down the whole Home screen's
    row listing for every other target too."""
    from amaterasu.agent.tui import picker

    good = tmp_path / "good.com"
    good.mkdir()
    (good / "state.json").write_text(json.dumps({"phase": "hunt"}))

    torn = tmp_path / "torn.com"
    torn.mkdir()
    (torn / "state.json").write_text(json.dumps({"phase": "hunt"}))
    (torn / "events.jsonl").write_text(
        '{"ts":"2026-10-24T10:00:00Z","type":"heartbeat"}\n"pwn"\n'
    )

    rows = picker.scan_targets(tmp_path)
    apexes = {r["apex"] for r in rows}
    assert {"good.com", "torn.com"} <= apexes


@pytest.mark.skipif(__import__("os").geteuid() == 0, reason="root ignores permission bits")
def test_parse_events_degrades_to_empty_not_raise_on_permission_denied_dir(tmp_path):
    """Task 8 survivor 2 widened (C6): `parse_events`'s own `path.exists()`
    is not caught by `pathlib`'s `_IGNORED_ERRNOS` -- a root-owned target
    dir (routine: arsenal tools run as root inside the Kali container and
    write into the mounted scope dir) makes this raise `PermissionError`
    straight out of `picker.scan_targets:102`, one target's crash taking
    down the whole Home-screen scan."""
    import os

    locked = tmp_path / "locked.com"
    locked.mkdir()
    events_path = locked / "events.jsonl"
    events_path.write_text("", encoding="utf-8")
    os.chmod(locked, 0o000)
    try:
        assert parse_events(events_path) == []
    finally:
        os.chmod(locked, 0o700)
