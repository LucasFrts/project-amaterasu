"""Post-run miss analysis: for each expected-but-unsolved challenge, categorize why
the agent missed it, using ONLY captured events + state (no re-LLM). Quarantined in
eval/ because only the eval oracle knows the expected/solved set."""
from __future__ import annotations

from amaterasu.agent.vuln_catalog import normalize_vuln_class

CATEGORIES = ("not-seen", "seen-not-dispatched", "dispatched-no-candidate",
              "hunted-empty", "candidate-rejected")


def _class_of(x: dict) -> str:
    return normalize_vuln_class(x.get("vuln_class") or "")


def categorize_misses(*, events: list[dict], state: dict,
                      challenges: list[dict]) -> list[dict]:
    surface_classes = {_class_of(s) for s in (state.get("surface") or [])}
    verdicts = [e for e in events if e.get("type") == "hunt_verdict"]
    findings = [e for e in events if e.get("type") == "finding"]
    rejects = [e for e in events
               if e.get("type") == "decision" and e.get("phase") == "validate"]

    misses = []
    for ch in challenges:
        if ch.get("solved"):
            continue
        vc = normalize_vuln_class(ch.get("vuln_class") or "")
        vc_verdicts = [v for v in verdicts if _class_of(v.get("detail", {})) == vc]
        vc_findings = [f for f in findings if _class_of(f.get("detail", {})) == vc]
        vc_rejects = [r for r in rejects if _class_of(r.get("detail", {})) == vc]

        if vc_findings and not any(f["detail"].get("confirmed") for f in vc_findings):
            reason = (vc_rejects[-1]["detail"].get("reason")
                      if vc_rejects else "candidate raised, not confirmed")
            cat = "candidate-rejected"
        elif vc_verdicts:
            d = vc_verdicts[-1].get("detail", {})
            turns = d.get("turns_used")
            if not turns:   # None or 0 — the hunt ran but returned nothing usable
                cat, reason = "hunted-empty", (
                    "lead hunted but returned empty (likely a weak/wrong lead for "
                    "this class; a stronger param lead was never served)")
            else:
                reason = d.get("why_no_candidate") or d.get("reason") or "—"
                if d.get("payloads_tried"):
                    reason = f"{reason} (tried: {', '.join(d['payloads_tried'][:4])})"
                cat = "dispatched-no-candidate"
        elif vc in surface_classes:
            reason = "lead existed but was never hunted (quota/budget)"
            cat = "seen-not-dispatched"
        else:
            reason = "no surface item / lead covered this class"
            cat = "not-seen"
        misses.append({"challenge": ch.get("name"), "vuln_class": vc,
                       "category": cat, "reason": reason})
    return misses


def render_miss_md(misses: list[dict]) -> str:
    rollup = {c: 0 for c in CATEGORIES}
    for m in misses:
        rollup[m["category"]] = rollup.get(m["category"], 0) + 1
    lines = ["# miss analysis", "", "## rollup", ""]
    for c in CATEGORIES:
        lines.append(f"- **{c}**: {rollup.get(c, 0)}")
    lines += ["", "## misses", "",
              "| challenge | class | category | reason |",
              "|---|---|---|---|"]
    for m in sorted(misses, key=lambda x: x["category"]):
        r = (m["reason"] or "").replace("|", "\\|")
        lines.append(f"| {m['challenge']} | {m['vuln_class']} | {m['category']} | {r} |")
    return "\n".join(lines) + "\n"
