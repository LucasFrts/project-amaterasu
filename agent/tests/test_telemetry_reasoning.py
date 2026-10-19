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


def test_verdict_reasoning_waf_block_response_is_not_surface_reached():
    # project_hollow_candidate_promotion (2026-09-02): a WAF's own 403 block page
    # was read as "the endpoint exists" because the derived-evidence fallback
    # counted ANY non-empty observed response, WAF or not.
    r = _verdict_reasoning({}, {}, why_stopped="no_progress",
                          responses=["403 waf-block blocked by envoy waf"])
    assert r["surface_reached"] is False
    assert r["payloads_tried"] == ["403 waf-block blocked by envoy waf"]  # kept, just not evidence


def test_verdict_reasoning_app_level_403_still_counts_as_surface_reached():
    # A real app denial (no WAF signature in the text) proves the app was reached.
    r = _verdict_reasoning({}, {}, why_stopped="no_progress",
                          responses=["403 Forbidden - insufficient role"])
    assert r["surface_reached"] is True


def test_verdict_reasoning_real_evidence_among_waf_noise_still_counts():
    r = _verdict_reasoning({}, {}, why_stopped="no_progress",
                          responses=["403 blocked by cloudflare", "200 reflected payload"])
    assert r["surface_reached"] is True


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
