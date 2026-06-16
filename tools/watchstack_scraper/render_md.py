"""Pure rendering of a CveRecord + DetailResult into a markdown document."""
from __future__ import annotations

from amaterasu.tools.watchstack_scraper.models import CveRecord, DetailResult


def filename_for(rec: CveRecord) -> str:
    return f"{rec.cve_id}.md"


def _q(value: str) -> str:
    """Quote a string for YAML, escaping backslashes and double quotes."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _qn(value: str | None) -> str:
    return "null" if value is None else _q(value)


def _num(value) -> str:
    return "null" if value is None else str(value)


def _links_block(links: list[str]) -> list[str]:
    if not links:
        return ["exploit_links: []"]
    out = ["exploit_links:"]
    out.extend(f"  - {link}" for link in links)
    return out


def render(rec: CveRecord, result: DetailResult, fetched_at: str) -> str:
    front = [
        "---",
        f"cve_id: {rec.cve_id}",
        f"year: {rec.year}",
        f"title: {_q(rec.title)}",
        f"severity: {rec.severity}",
        f"cvss: {_num(rec.cvss)}",
        f"vendor: {_qn(rec.vendor)}",
        f"product: {_qn(rec.product)}",
        f"version_range: {_qn(rec.version_range)}",
        f"impact_vector: {_qn(rec.impact_vector)}",
        f"authentication: {_qn(rec.authentication)}",
        *_links_block(rec.exploit_links),
        f"detail_url: {rec.detail_url}",
        f"content_source: {result.content_source.value}",
        f"fetched_at: {fetched_at}",
        "tags: []",
        "---",
        "",
        result.body.strip(),
        "",
    ]
    return "\n".join(front)
