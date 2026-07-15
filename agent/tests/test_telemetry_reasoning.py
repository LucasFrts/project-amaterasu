import json
import threading
from pathlib import Path
from amaterasu.agent.telemetry import EventLog
from amaterasu.agent.orchestrator import _verdict_reasoning  # new helper (Step 3)


def test_verdict_reasoning_extracts_fields():
    verdict = {"status": "killed", "kill_reason": "payload reflected but sanitized",
               "payloads_tried": ["<script>", "\"><img src=x>"], "surface_reached": True}
    hres = {"turns_used": 4}
    r = _verdict_reasoning(verdict, hres, why_stopped="no_progress")
    assert r["payloads_tried"] == ["<script>", "\"><img src=x>"]
    assert r["surface_reached"] is True
    assert "sanitized" in r["why_no_candidate"]
    assert r["why_stopped"] == "no_progress"


def test_verdict_reasoning_defaults_when_absent():
    r = _verdict_reasoning({"status": "killed"}, {}, why_stopped="budget_exhausted")
    assert r["payloads_tried"] == []
    assert r["surface_reached"] is False
    assert r["why_stopped"] == "budget_exhausted"


def test_emit_is_atomic_under_concurrency(tmp_path):
    """telemetry.emit is already lock-guarded — this is the characterization test that
    proves concurrent worker emits (width>1) never interleave a half-written line."""
    elog = EventLog(tmp_path)
    def worker(n):
        for i in range(50):
            elog.emit("hunt_verdict", host=f"h{n}", detail={"i": i, "vuln_class": "xss"})
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads: t.start()
    for t in threads: t.join()
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    assert len(lines) == 8 * 50
    for l in lines:  # every line is complete, parseable JSON — no interleave
        json.loads(l)
