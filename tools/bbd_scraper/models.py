"""Data models for the bbd_scraper."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ContentSource(str, Enum):
    FULL = "full"        # full external article body captured
    EXCERPT = "excerpt"  # extraction failed; fell back to the aggregator excerpt


class ExtractedWith(str, Enum):
    STATIC = "static"        # trafilatura on raw HTML
    PLAYWRIGHT = "playwright"  # trafilatura on rendered DOM
    NONE = "none"            # nothing worked; excerpt fallback


@dataclass(frozen=True)
class Post:
    """One bugbountydaily aggregator entry (a row of the Supabase `links` table)."""
    bbd_id: int
    url: str
    title: str
    description: str           # short excerpt
    published: str | None      # ISO date (original_created_at) or None
    added: str | None          # ISO date (created_at) or None


@dataclass
class ExtractResult:
    """Outcome of trying to extract a post's external article."""
    body: str
    content_source: ContentSource
    extracted_with: ExtractedWith
    word_count: int
