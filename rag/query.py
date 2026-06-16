"""Query core: embed -> Chroma filter -> impact-aware re-rank."""
from __future__ import annotations

from dataclasses import dataclass

from amaterasu.rag.config import OVERFETCH, QUERY_PREFIX, RANK_WEIGHT


@dataclass
class Hit:
    title: str
    source: str
    ref: str            # cve_id for watchstack, url for bbd
    severity: str | None
    impact_tier: int
    vuln_class: list[str]
    heading: str
    snippet: str
    score: float


def build_where(impact: str | None, severity: str | None,
                min_year: int | None, source: str | None) -> dict | None:
    conds: list[dict] = []
    if source:
        conds.append({"source": source})
    if severity:
        conds.append({"severity": severity})
    if min_year:
        conds.append({"year": {"$gte": min_year}})
    if impact:
        conds.append({f"vc_{impact.replace('-', '_')}": True})
    if not conds:
        return None
    if len(conds) == 1:
        return conds[0]
    return {"$and": conds}


def _to_hit(cand: dict, weight: float) -> Hit:
    meta = cand["meta"]
    sim = 1.0 - float(cand["distance"])
    tier = int(meta.get("impact_tier", 3))
    classes = [c for c in meta.get("vuln_class", "").split(",") if c]
    ref = meta.get("doc_id") if meta.get("source") == "watchstack" else meta.get("url")
    return Hit(
        title=meta.get("title", ""),
        source=meta.get("source", ""),
        ref=ref or meta.get("doc_id", ""),
        severity=meta.get("severity"),
        impact_tier=tier,
        vuln_class=classes,
        heading=meta.get("heading", ""),
        snippet=cand["document"],
        score=sim - tier * weight,
    )


def query(text: str, k: int = 8, impact: str | None = None,
          severity: str | None = None, min_year: int | None = None,
          source: str | None = None, *, embedder, store,
          weight: float = RANK_WEIGHT, overfetch: int = OVERFETCH) -> list[Hit]:
    qvec = embedder.encode([QUERY_PREFIX + text])[0]
    where = build_where(impact, severity, min_year, source)
    candidates = store.query(qvec, where, k * overfetch)
    hits = [_to_hit(c, weight) for c in candidates]
    hits.sort(key=lambda h: h.score, reverse=True)
    return hits[:k]
