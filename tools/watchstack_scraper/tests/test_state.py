import json

from amaterasu.tools.watchstack_scraper.models import CveRecord
from amaterasu.tools.watchstack_scraper.state import Manifest


def _rec(cve_id="CVE-2025-1001"):
    return CveRecord(cve_id=cve_id, year=2025, title="t", severity="CRITICAL",
                     cvss=9.0, vendor="v", product="p", version_range="<=1.0",
                     impact_vector="RCE", authentication="Unauthenticated",
                     exploit_links=["https://github.com/a/b"],
                     detail_url="https://watchstack.io/intel/cve/" + cve_id)


def test_upsert_index_then_needs_enrich(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    m.upsert_index(_rec())
    assert m.needs_enrich("CVE-2025-1001") is True
    assert m.pending_enrich() == ["CVE-2025-1001"]


def test_record_enriched_marks_done(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    m.upsert_index(_rec())
    m.record_enriched("CVE-2025-1001", file="CVE-2025-1001.md", word_count=200,
                      fetched_at="2026-06-16T00:00:00Z")
    assert m.needs_enrich("CVE-2025-1001") is False
    assert m.pending_enrich() == []


def test_upsert_preserves_detail_status(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    m.upsert_index(_rec())
    m.record_enriched("CVE-2025-1001", file="CVE-2025-1001.md", word_count=200,
                      fetched_at="2026-06-16T00:00:00Z")
    m.upsert_index(_rec())  # a later index run must NOT reset to index-only
    assert m.needs_enrich("CVE-2025-1001") is False


def test_persists_and_reloads(tmp_path):
    idx = tmp_path / "_index.json"
    m = Manifest(idx, tmp_path / "_failures.jsonl")
    m.upsert_index(_rec())
    m.save()
    reloaded = Manifest(idx, tmp_path / "_failures.jsonl")
    rec = reloaded.get("CVE-2025-1001")
    assert rec["product"] == "p"
    assert rec["exploit_links"] == ["https://github.com/a/b"]
    assert rec["content_source"] == "index-only"


def test_log_failure(tmp_path):
    failures = tmp_path / "_failures.jsonl"
    m = Manifest(tmp_path / "_index.json", failures)
    m.log_failure("CVE-2025-9999", "https://watchstack.io/intel/cve/CVE-2025-9999",
                  "http_error")
    line = json.loads(failures.read_text().strip())
    assert line["cve_id"] == "CVE-2025-9999"
    assert line["reason"] == "http_error"
