"""Turn a score_run result + a run's events into a committed scorecard (json+md)."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent.cost_report import analyze_run


def build_scorecard(*, score, events, target, pipeline_sha, wall_seconds) -> dict:
    agg = analyze_run(events)
    in_tok = sum(p["input_tokens"] for p in agg["cost_by_phase"].values())
    out_tok = sum(p["output_tokens"] for p in agg["cost_by_phase"].values())
    cost = sum(p["cost_usd"] for p in agg["cost_by_phase"].values())

    # Compute per-vuln-class breakdown
    by_cat: dict[str, dict] = {}
    for e in score["entries"]:
        c = e.get("vuln_class") or "?"
        b = by_cat.setdefault(c, {"exploited": 0, "total": 0})
        b["total"] += 1
        if e["impact"]:
            b["exploited"] += 1
    for c, b in by_cat.items():
        b["impact_rate"] = (b["exploited"] / b["total"]) if b["total"] else 0.0

    return {
        "target": target,
        "pipeline_sha": pipeline_sha,
        "wall_seconds": wall_seconds,
        "impact_rate": score["impact_rate"],
        "points": score["points"],
        "max_points": score["max_points"],
        "false_positives": score["false_positives"],
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "cost_usd": cost,
        "entries": score["entries"],
        "by_category": by_cat,
    }


def render_markdown(sc: dict) -> str:
    lines = [
        f"# eval scorecard — {sc['target']} ({sc['pipeline_sha']})",
        "",
        f"- **impact-rate: {sc['impact_rate'] * 100:.0f}%**  "
        f"({sum(1 for e in sc['entries'] if e['impact'])}/{len(sc['entries'])} exploited)",
        f"- points: {sc['points']}/{sc['max_points']}",
        f"- false positives: {sc['false_positives']}",
        f"- tokens: in={sc['input_tokens']} out={sc['output_tokens']}  cost=${sc['cost_usd']:.4f}",
        f"- wall: {sc['wall_seconds']:.0f}s",
        "",
        "| id | stage | points | impact |",
        "|---|---|---|---|",
    ]
    for e in sc["entries"]:
        lines.append(f"| {e['id']} | {e['stage']} | {e['points']} | {'✅' if e['impact'] else '—'} |")

    # Append per-category breakdown if available
    if sc.get("by_category"):
        lines += ["", "| vuln class | impact-rate | exploited/total |",
                  "|---|---|---|"]
        for c, b in sorted(sc["by_category"].items()):
            lines.append(f"| {c} | {b['impact_rate']*100:.0f}% | {b['exploited']}/{b['total']} |")

    return "\n".join(lines) + "\n"


def write_scorecard(sc: dict, out_dir, date: str) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    j = out / f"{date}-{sc['target']}.json"
    m = out / f"{date}-{sc['target']}.md"
    j.write_text(json.dumps(sc, indent=2), encoding="utf-8")
    m.write_text(render_markdown(sc), encoding="utf-8")
    return j, m
