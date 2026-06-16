"""Data models for the watchstack_scraper."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class ContentSource(str, Enum):
    DETAIL = "detail"          # full detail page captured
    INDEX_ONLY = "index-only"  # only the listing card (no detail body)


@dataclass
class CveRecord:
    """One exploitable CVE parsed from a watchstack listing card."""
    cve_id: str
    year: int
    title: str
    severity: str                       # CRITICAL | HIGH | MEDIUM | LOW
    cvss: float | None
    vendor: str | None
    product: str | None
    version_range: str | None
    impact_vector: str | None
    authentication: str | None
    exploit_links: list[str] = field(default_factory=list)
    detail_url: str = ""


@dataclass
class DetailResult:
    """Outcome of fetching a CVE detail page."""
    body: str
    content_source: ContentSource
    word_count: int
