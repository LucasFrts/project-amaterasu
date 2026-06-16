"""Parse watchstack listing HTML into CveRecord objects.

Each field is extracted independently and degrades to None on absence, so
markup drift breaks individual fields (caught by tests) rather than crashing.
"""
from __future__ import annotations

import html as html_lib
import math
import re

from amaterasu.tools.watchstack_scraper import config
from amaterasu.tools.watchstack_scraper.models import CveRecord

# Note: _DETAIL_RE doubles as the card-split anchor in split_cards(). A cross-reference
# link to /intel/cve/<id> inside an exploit section would split the parent card early.
# Acceptable for the current layout; update split_cards if watchstack adds related-CVE links.
_DETAIL_RE = re.compile(r'href="(/intel/cve/(CVE-\d{4}-\d{4,}))"')
_EXPLOIT_RE = re.compile(
    r'href="(https?://(?:github\.com|www\.exploit-db\.com|gitlab\.com|'
    r'packetstormsecurity\.com)[^"]*)"'
)


def _clean(text: str) -> str:
    return html_lib.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text)).strip())


def split_cards(page_html: str) -> list[str]:
    """Split a listing page into per-card HTML slices on the detail-link anchor."""
    starts = [m.start() for m in _DETAIL_RE.finditer(page_html)]
    if not starts:
        return []
    bounds = starts + [len(page_html)]
    return [page_html[bounds[i]:bounds[i + 1]] for i in range(len(starts))]


def total_pages(page_html: str, page_size: int = config.PAGE_SIZE) -> int | None:
    m = re.search(r"Found\s*<[^>]*>\s*([\d,]+)", page_html)
    if not m:
        return None
    total = int(m.group(1).replace(",", ""))
    return math.ceil(total / page_size)


def parse_card(card: str) -> CveRecord:
    detail = _DETAIL_RE.search(card)
    if detail:
        detail_path, cve_id = detail.group(1), detail.group(2)
        detail_url = config.BASE_URL + detail_path
        year = int(cve_id.split("-")[1])
    else:
        cve_id, detail_url, year = "", "", 0

    title_m = re.search(r'line-clamp-1[^>]*>(.*?)</p>', card, re.S)
    title = _clean(title_m.group(1)) if title_m else ""

    sev_m = re.search(
        r">Severity</span>\s*<span[^>]*>\s*(CRITICAL|HIGH|MEDIUM|LOW)", card, re.S)
    severity = sev_m.group(1) if sev_m else None

    cvss_m = re.search(r'<span class="text-xl font-black">\s*([\d.]+)\s*</span>', card)
    cvss = float(cvss_m.group(1)) if cvss_m else None

    # Target Stack region: from its label to the next labeled block (or end).
    ts_m = re.search(
        r">Target Stack</span>(.*?)(?:>Impact Vector</|>Authentication</|\Z)",
        card, re.S)
    vendor = product = version_range = None
    if ts_m:
        region = ts_m.group(1)
        versions = [
            html_lib.unescape(_clean(v))
            for v in re.findall(r'font-mono[^>]*>(.*?)</span>', region, re.S)
        ]
        versions = [v for v in versions if v]
        version_range = ", ".join(versions) or None
        # Strip the version badge block before extracting vendor/product text
        region_nobadge = re.sub(
            r'<div class="ml-2[^>]*>.*?</div>', "", region, flags=re.S)
        # Inline leaf-span text (e.g. <span ...>/</span>) before cleaning tags
        region_inlined = re.sub(
            r'<span[^>]*>([^<]*)</span>', r'\1', region_nobadge, flags=re.S)
        # Extract only the truncate block span content (vendor/product line)
        tb_m = re.search(r'truncate block[^>]*>(.*?)</span>', region_inlined, re.S)
        if tb_m:
            text = _clean(tb_m.group(1))
        else:
            text = _clean(region_inlined)
        parts = [p.strip() for p in text.split("/")] if text else []
        vendor = parts[0] if len(parts) >= 1 and parts[0] else None
        product = parts[1] if len(parts) >= 2 and parts[1] else None

    iv_m = re.search(
        r">Impact Vector</span>\s*<span[^>]*>(.*?)</span>", card, re.S)
    impact_vector = _clean(iv_m.group(1)) if iv_m else None

    auth_m = re.search(
        r">Authentication</span>\s*<span[^>]*>(.*?)</span>", card, re.S)
    authentication = _clean(auth_m.group(1)) if auth_m else None

    exploit_links = list(dict.fromkeys(_EXPLOIT_RE.findall(card)))

    return CveRecord(
        cve_id=cve_id, year=year, title=title, severity=severity, cvss=cvss,
        vendor=vendor, product=product, version_range=version_range,
        impact_vector=impact_vector, authentication=authentication,
        exploit_links=exploit_links, detail_url=detail_url,
    )
