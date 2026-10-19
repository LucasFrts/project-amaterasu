"""Write-up fallback skeleton: a per-lead consecutive-failure tally and a
cap-bounded METHODOLOGY-block builder that degrades to a no-op until the
arsenal RAG source is wired. No hunt-loop wiring is exercised here — this pins
the pure unit."""
from amaterasu.agent.writeup_fallback import LeadFailureTally, build_methodology_block
from amaterasu.agent.config import WRITEUP_FALLBACK_CAP, TOOL_OBS_CAP_BYTES


def test_tally_fires_after_cap_consecutive_failures():
    t = LeadFailureTally()
    for _ in range(WRITEUP_FALLBACK_CAP - 1):
        t.record("lead-1", failed=True)
    assert t.should_inject("lead-1") is False
    t.record("lead-1", failed=True)
    assert t.should_inject("lead-1") is True


def test_tally_resets_on_progress():
    t = LeadFailureTally()
    for _ in range(WRITEUP_FALLBACK_CAP):
        t.record("lead-1", failed=True)
    t.record("lead-1", failed=False)        # a candidate/progress lap
    assert t.should_inject("lead-1") is False


def test_tally_is_per_lead():
    t = LeadFailureTally()
    for _ in range(WRITEUP_FALLBACK_CAP):
        t.record("lead-1", failed=True)
    assert t.should_inject("lead-1") is True
    assert t.should_inject("lead-2") is False


def test_methodology_block_noop_without_rag():
    assert build_methodology_block("xss", rag_fn=None) == ""


def test_methodology_block_noop_on_empty_hits():
    assert build_methodology_block("xss", rag_fn=lambda q, *, source, k: []) == ""


def test_methodology_block_has_header_and_text():
    block = build_methodology_block(
        "idor", rag_fn=lambda q, *, source, k: [{"text": "swap the id param"}])
    assert "METHODOLOGY" in block and "swap the id param" in block


def test_methodology_block_respects_cap():
    huge = [{"text": "X" * 50000}]
    block = build_methodology_block("sqli", rag_fn=lambda q, *, source, k: huge)
    assert "METHODOLOGY" in block and len(block.encode()) <= TOOL_OBS_CAP_BYTES


def test_methodology_block_degrades_on_rag_exception():
    def _boom(q, *, source, k):
        raise RuntimeError("rag down")
    assert build_methodology_block("ssrf", rag_fn=_boom) == ""
