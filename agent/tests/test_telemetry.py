import json
import threading
import time
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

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


def test_emit_finding_notifies(tmp_path):
    rec = _RecordingNotifier()
    log = EventLog(tmp_path, notifier=rec)
    log.emit("finding", detail={"vuln_class": "sqli"})
    assert len(rec.calls) == 1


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


def test_subsystem_passes_through_agent_id(tmp_path):
    log = EventLog(tmp_path)
    log.subsystem("impact_validation", host="api.t.com", phase="validate",
                  agent_id="validate:api.t.com:1", ran=True)
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    rec = json.loads(lines[-1])
    assert rec["agent_id"] == "validate:api.t.com:1"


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
