"""Tests for the pure agent-browser output parsers in agent/browser.py.

Fixtures are REAL captured agent-browser output (Task 1 spike), not the
pre-spike guessed shapes from the original task brief.
"""
from __future__ import annotations

from pathlib import Path

from amaterasu.agent.browser import (
    parse_ab_current_url,
    parse_ab_network_request,
    parse_ab_network_rows,
    parse_ab_response_body,
    parse_ab_snapshot_links,
)

FIXTURES = Path(__file__).parent / "fixtures" / "agent_browser"


def _read(name: str) -> str:
    return (FIXTURES / name).read_text()


def test_parse_ab_network_rows_shape():
    rows = parse_ab_network_rows(_read("network_requests.json"))
    assert rows
    first = rows[0]
    assert set(first.keys()) == {"reqid", "method", "url", "status"}
    assert isinstance(first["reqid"], str) and first["reqid"]
    assert isinstance(first["status"], int)
    assert first["method"] == "GET"
    assert first["url"].startswith("http")


def test_parse_ab_network_request_detail():
    detail = parse_ab_network_request(_read("network_request_detail.json"))
    assert detail["url"].startswith("http")
    assert isinstance(detail["headers"], dict)
    assert detail["headers"]


def test_parse_ab_response_body():
    body = parse_ab_response_body(_read("network_request_detail.json"))
    assert isinstance(body, str)
    assert body


def test_parse_ab_current_url_bare_text():
    url = parse_ab_current_url(_read("get_url.txt"))
    assert url.startswith("http")


def test_parse_ab_snapshot_links():
    links = parse_ab_snapshot_links(_read("snapshot_links.txt"))
    assert len(links) == 4
    assert [l["ref"] for l in links] == ["e1", "e2", "e3", "e4"]
    assert [l["name"] for l in links] == ["1", "2", "3", "4"]
    for link in links:
        assert "url" not in link


def test_parse_ab_network_rows_empty_and_malformed_safety():
    assert parse_ab_network_rows("") == []
    assert parse_ab_network_rows("{}") == []


def test_parse_ab_snapshot_links_with_urls():
    links = parse_ab_snapshot_links(_read("snapshot_links_urls.txt"))
    assert len(links) == 4
    assert [l["ref"] for l in links] == ["e1", "e2", "e3", "e4"]
    for i, link in enumerate(links, start=1):
        assert link["url"] == f"https://httpbin.org/links/5/{i}"
