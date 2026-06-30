import json
import threading
import time
from datetime import datetime, timedelta, timezone
from io import StringIO
from unittest.mock import patch

from amaterasu.agent.telemetry import EventLog, compute_health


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
