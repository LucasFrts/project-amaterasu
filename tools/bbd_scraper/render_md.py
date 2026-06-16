"""Pure rendering of a Post + ExtractResult into a markdown document."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from amaterasu.tools.bbd_scraper.models import Post, ExtractResult

_SLUG_MAX = 60


def slugify(title: str) -> str:
    s = title.lower()
    s = re.sub(r"[^a-z0-9]+", "-", s)
    s = s.strip("-")
    if len(s) > _SLUG_MAX:
        s = s[:_SLUG_MAX].rstrip("-")
    return s or "untitled"


def filename_for(post: Post) -> str:
    return f"{post.bbd_id}-{slugify(post.title)}.md"


def _yaml_str(value: str) -> str:
    """Quote a string for YAML, escaping backslashes and double quotes."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _yaml_scalar(value: str | None) -> str:
    return "null" if value is None else value


def _domain(url: str) -> str:
    return urlparse(url).netloc


def render(post: Post, result: ExtractResult, fetched_at: str) -> str:
    front = [
        "---",
        f"bbd_id: {post.bbd_id}",
        f"title: {_yaml_str(post.title)}",
        f"source_url: {post.url}",
        f"source_domain: {_domain(post.url)}",
        f"published: {_yaml_scalar(post.published)}",
        f"added: {_yaml_scalar(post.added)}",
        f"excerpt: {_yaml_str(post.description)}",
        f"content_source: {result.content_source.value}",
        f"extracted_with: {result.extracted_with.value}",
        f"word_count: {result.word_count}",
        f"fetched_at: {fetched_at}",
        "tags: []",
        "---",
        "",
        result.body.strip(),
        "",
    ]
    return "\n".join(front)
