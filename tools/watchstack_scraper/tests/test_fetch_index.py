import httpx

from amaterasu.tools.watchstack_scraper.fetch_index import (
    matches, fetch_index,
)
from amaterasu.tools.watchstack_scraper.models import CveRecord


def _rec(cve_id, severity, year=None):
    y = year or int(cve_id.split("-")[1])
    return CveRecord(cve_id=cve_id, year=y, title="t", severity=severity,
                     cvss=9.0, vendor="v", product="p", version_range=None,
                     impact_vector="RCE", authentication="Unauthenticated",
                     exploit_links=[], detail_url="")


def test_matches_filter():
    assert matches(_rec("CVE-2025-1001", "CRITICAL")) is True
    assert matches(_rec("CVE-2024-1002", "HIGH")) is True
    assert matches(_rec("CVE-2026-1003", "MEDIUM")) is False   # severity
    assert matches(_rec("CVE-2019-1004", "CRITICAL")) is False  # year
    assert matches(_rec("CVE-2024-1234", "CRITICAL")) is False  # placeholder


def _page(card_ids_and_sev):
    # build a minimal listing page with given (cve_id, severity) cards
    cards = []
    for cid, sev in card_ids_and_sev:
        cards.append(
            f'<a href="/intel/cve/{cid}">{cid}</a>'
            f'<p class="line-clamp-1">T {cid}</p>'
            f'>Severity</span><span class="x">{sev}</span>'
        )
    found = 'Found <span>44</span> Vulnerabilities'
    return found + "".join(cards)


def test_fetch_index_filters_and_paginates():
    # total 44 -> ceil(44/22)=2 pages
    pages = {
        1: _page([("CVE-2026-1010", "CRITICAL"), ("CVE-2019-1111", "CRITICAL")]),
        2: _page([("CVE-2025-1212", "HIGH"), ("CVE-2026-1313", "LOW")]),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params["page"])
        return httpx.Response(200, text=pages.get(page, "Found <span>44</span> x"))

    client = httpx.Client(transport=httpx.MockTransport(handler),
                          base_url="https://watchstack.test")
    recs = fetch_index(client=client)
    ids = sorted(r.cve_id for r in recs)
    # kept: 2026-1010 CRITICAL, 2025-1212 HIGH. dropped: 2019 (year), LOW (sev)
    assert ids == ["CVE-2025-1212", "CVE-2026-1010"]


def test_fetch_index_dedups_by_cve_id():
    dup = _page([("CVE-2026-1010", "CRITICAL")])

    def handler(request: httpx.Request) -> httpx.Response:
        # both pages return the same card
        return httpx.Response(200, text='Found <span>44</span> ' + dup)

    client = httpx.Client(transport=httpx.MockTransport(handler),
                          base_url="https://watchstack.test")
    recs = fetch_index(client=client)
    assert [r.cve_id for r in recs] == ["CVE-2026-1010"]
