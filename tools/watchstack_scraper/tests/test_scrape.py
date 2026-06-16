from amaterasu.tools.watchstack_scraper.models import (
    CveRecord, DetailResult, ContentSource,
)
from amaterasu.tools.watchstack_scraper.state import Manifest
from amaterasu.tools.watchstack_scraper.scrape import (
    RateLimiter, enrich_one,
)


def _rec(cve_id="CVE-2025-1001"):
    return CveRecord(cve_id=cve_id, year=2025, title="t", severity="CRITICAL",
                     cvss=9.0, vendor="v", product="p", version_range=None,
                     impact_vector="RCE", authentication="Unauthenticated",
                     exploit_links=[], detail_url="https://watchstack.io/intel/cve/" + cve_id)


def test_rate_limiter_spaces_calls():
    import time
    rl = RateLimiter(min_interval=0.05)
    t0 = time.monotonic()
    rl.wait(); rl.wait(); rl.wait()
    assert time.monotonic() - t0 >= 0.10  # 3 calls => >= 2 intervals


def test_enrich_one_writes_and_records(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    m.upsert_index(_rec())
    posts_dir = tmp_path / "posts"

    def fake_fetch(url):
        return DetailResult("# Body\n\n" + "word " * 50,
                            ContentSource.DETAIL, 50)

    enrich_one(_rec(), m, posts_dir, fetch=fake_fetch,
               fetched_at="2026-06-16T00:00:00Z")
    written = posts_dir / "CVE-2025-1001.md"
    assert written.exists()
    assert "cve_id: CVE-2025-1001" in written.read_text()
    assert m.needs_enrich("CVE-2025-1001") is False


def test_enrich_one_failure_logs_and_keeps_pending(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    m.upsert_index(_rec())
    posts_dir = tmp_path / "posts"

    def fake_fetch(url):
        return DetailResult("", ContentSource.INDEX_ONLY, 0)

    enrich_one(_rec(), m, posts_dir, fetch=fake_fetch,
               fetched_at="2026-06-16T00:00:00Z")
    # index-only => still pending, failure logged, no file written
    assert m.needs_enrich("CVE-2025-1001") is True
    assert (tmp_path / "_failures.jsonl").exists()
    assert not (posts_dir / "CVE-2025-1001.md").exists()
