import json
import threading
import time

from amaterasu.agent.telemetry import EventLog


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
