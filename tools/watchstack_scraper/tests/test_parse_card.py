from pathlib import Path

from amaterasu.tools.watchstack_scraper.parse_card import (
    parse_card, split_cards, total_pages,
)

FIXTURE = (Path(__file__).parent / "fixtures" / "card.html").read_text()


def test_parse_card_full_fixture():
    rec = parse_card(FIXTURE)
    assert rec.cve_id == "CVE-2025-6254"
    assert rec.year == 2025
    assert rec.title == "WordPress Doctreat Core Plugin Privilege Escalation"
    assert rec.severity == "CRITICAL"
    assert rec.cvss == 9.8
    assert rec.vendor == "Doctreat Core"
    assert rec.product == "Doctreat Core plugin"
    assert rec.version_range == "<=1.6.8"
    assert rec.impact_vector == "Privilege Escalation"
    assert rec.authentication == "Authenticated"
    assert rec.exploit_links == ["https://github.com/example/CVE-2025-6254-poc"]
    assert rec.detail_url == "https://watchstack.io/intel/cve/CVE-2025-6254"


def test_parse_card_missing_cvss_and_version():
    html = '''
    <a href="/intel/cve/CVE-2024-9999">CVE-2024-9999</a>
    <p class="line-clamp-1">Some Product RCE</p>
    <span>Severity</span><span class="text-xl font-black uppercase text-orange-500">HIGH</span>
    <span>Target Stack</span><span class="truncate block">Acme <span>/</span> Acme Server</span>
    <span>Impact Vector</span><span class="block">Remote Code Execution</span>
    <span>Authentication</span><span class="text-emerald-500">Unauthenticated</span>
    '''
    rec = parse_card(html)
    assert rec.cve_id == "CVE-2024-9999"
    assert rec.severity == "HIGH"
    assert rec.cvss is None
    assert rec.version_range is None
    assert rec.vendor == "Acme"
    assert rec.product == "Acme Server"
    assert rec.impact_vector == "Remote Code Execution"
    assert rec.authentication == "Unauthenticated"
    assert rec.exploit_links == []


def test_parse_card_multiple_exploit_links_dedup():
    html = '''
    <a href="/intel/cve/CVE-2026-1111">CVE-2026-1111</a>
    <p class="line-clamp-1">X</p>
    <a href="https://github.com/a/x">gh</a>
    <a href="https://www.exploit-db.com/exploits/52610">edb</a>
    <a href="https://github.com/a/x">dup</a>
    '''
    rec = parse_card(html)
    assert rec.exploit_links == [
        "https://github.com/a/x",
        "https://www.exploit-db.com/exploits/52610",
    ]


def test_split_cards_splits_on_detail_links():
    page = (
        '<a href="/intel/cve/CVE-2025-1000">CVE-2025-1000</a> aaa'
        '<a href="/intel/cve/CVE-2025-2000">CVE-2025-2000</a> bbb'
    )
    cards = split_cards(page)
    assert len(cards) == 2
    assert "CVE-2025-1000" in cards[0] and "aaa" in cards[0]
    assert "CVE-2025-2000" in cards[1] and "bbb" in cards[1]


def test_total_pages_from_found_count():
    html = 'Found <span>31319</span> Vulnerabilities with Exploits'
    assert total_pages(html, page_size=22) == 1424  # ceil(31319/22)


def test_total_pages_missing_returns_none():
    assert total_pages("no count here", page_size=22) is None
