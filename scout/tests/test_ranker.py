import pytest

from amaterasu.scout.ranker import rank_programs, score_program


class FakeClient:
    def __init__(self, stats):
        self._stats = stats

    def get_program_stats(self, handle):
        return self._stats.get(handle, {"error": "not found"})

    def get_program_policy(self, handle):
        return {"scopes": []}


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
