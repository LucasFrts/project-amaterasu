"""Render battery results as a terminal table or JSON."""

from __future__ import annotations


def to_json(results: list[dict]) -> list[dict]:
    out = []
    for r in results:
        o = r.get("oracle")
        out.append({
            "scenario_id": r.get("scenario_id"),
            "vuln_class": r.get("vuln_class"),
            "tier": r.get("tier"),
            "otype": getattr(o, "otype", None),
            "hit": getattr(o, "hit", None),
            "url": (r.get("request") or {}).get("url"),
            "refused": r.get("refused"),
            "evidence": getattr(o, "evidence", {}),
        })
    return out


def render(results: list[dict]) -> str:
    rows = to_json(results)
    strong = [r for r in rows if r["tier"] == "strong"]
    weak = [r for r in rows if r["tier"] == "weak"]
    refused = [r for r in rows if r["refused"]]
    lines = [
        f"battery: {len(rows)} scenarios | strong {len(strong)} | weak {len(weak)} "
        f"| refused {len(refused)}",
        "",
    ]
    for r in strong + weak:
        lines.append(f"  [{r['tier']:<6}] {r['vuln_class']:<16} {r['otype'] or '-':<10} {r['url'] or '-'}")
    if not strong and not weak:
        lines.append("  (no oracle hits)")
    return "\n".join(lines)
