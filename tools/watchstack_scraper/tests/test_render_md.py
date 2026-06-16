from amaterasu.tools.watchstack_scraper.models import (
    CveRecord, DetailResult, ContentSource,
)
from amaterasu.tools.watchstack_scraper.render_md import render, filename_for


REC = CveRecord(
    cve_id="CVE-2025-6254", year=2025,
    title='WordPress Doctreat Core Plugin Privilege Escalation',
    severity="CRITICAL", cvss=9.8, vendor="Doctreat Core",
    product="Doctreat Core plugin", version_range="<=1.6.8",
    impact_vector="Privilege Escalation", authentication="Authenticated",
    exploit_links=["https://github.com/example/CVE-2025-6254-poc"],
    detail_url="https://watchstack.io/intel/cve/CVE-2025-6254",
)


def test_filename_for():
    assert filename_for(REC) == "CVE-2025-6254.md"


def test_render_detail():
    result = DetailResult(body="# Report\n\nFull analysis.",
                          content_source=ContentSource.DETAIL, word_count=120)
    md = render(REC, result, fetched_at="2026-06-16T12:00:00Z")
    assert md.startswith("---\n")
    assert "cve_id: CVE-2025-6254" in md
    assert "year: 2025" in md
    assert 'title: "WordPress Doctreat Core Plugin Privilege Escalation"' in md
    assert "severity: CRITICAL" in md
    assert "cvss: 9.8" in md
    assert 'vendor: "Doctreat Core"' in md
    assert 'product: "Doctreat Core plugin"' in md
    assert 'version_range: "<=1.6.8"' in md
    assert 'impact_vector: "Privilege Escalation"' in md
    assert 'authentication: "Authenticated"' in md
    assert "detail_url: https://watchstack.io/intel/cve/CVE-2025-6254" in md
    assert "content_source: detail" in md
    assert "fetched_at: 2026-06-16T12:00:00Z" in md
    assert "tags: []" in md
    assert "exploit_links:" in md
    assert "  - https://github.com/example/CVE-2025-6254-poc" in md
    assert md.rstrip().endswith("Full analysis.")
    assert md.count("\n---\n") == 1


def test_render_null_fields_and_empty_links():
    rec = CveRecord(cve_id="CVE-2024-0001", year=2024, title='X "q"',
                    severity="HIGH", cvss=None, vendor=None, product=None,
                    version_range=None, impact_vector=None, authentication=None,
                    exploit_links=[], detail_url="https://watchstack.io/intel/cve/CVE-2024-0001")
    result = DetailResult(body="", content_source=ContentSource.INDEX_ONLY,
                          word_count=0)
    md = render(rec, result, fetched_at="2026-06-16T12:00:00Z")
    assert "cvss: null" in md
    assert "vendor: null" in md
    assert "version_range: null" in md
    assert 'title: "X \\"q\\""' in md
    assert "exploit_links: []" in md
    assert "content_source: index-only" in md
