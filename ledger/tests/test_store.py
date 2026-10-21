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
