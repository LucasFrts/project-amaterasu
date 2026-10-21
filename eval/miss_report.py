"""Post-run miss analysis: for each expected-but-unsolved challenge, categorize why
the agent missed it, using ONLY captured events + state (no re-LLM). Quarantined in
eval/ because only the eval oracle knows the expected/solved set."""
from __future__ import annotations

from amaterasu.agent.vuln_catalog import normalize_vuln_class

CATEGORIES = ("not-seen", "seen-not-dispatched", "dispatched-no-candidate",
              "hunted-empty", "candidate-rejected")


def _class_of(x: dict) -> str:
    return normalize_vuln_class(x.get("vuln_class") or "")


def _endpoint_hints(manifest: list[dict] | None) -> dict[str, str]:
    """challenge_key -> the oracle's expected endpoint hint (lowercased). A challenge
    with no hint is matched on vuln_class alone, as before."""
    out: dict[str, str] = {}
    for e in manifest or []:
        key = e.get("challenge_key")
        hint = str(e.get("endpoint_hint") or "").strip().lower()
        if key and hint and key not in out:
            out[key] = hint
    return out


def _about(ev: dict, vc: str, hint: str, *, lead_key_only: bool = False) -> bool:
    """Does this event concern the challenge's (vuln_class, endpoint)? With no hint it
    is class-only. With a hint the event must name that endpoint, so one endpoint's
    verdict/finding/reason never stands in for another endpoint of the same class."""
    d = ev.get("detail") or {}
    if _class_of(d) != vc:
        return False
    if not hint:
        return True
    if lead_key_only and d.get("lead_key"):
        text = str(d["lead_key"])
    else:
        text = " ".join(str(v) for v in d.values())
    return hint in text.lower()


def categorize_misses(*, events: list[dict], state: dict,
                      challenges: list[dict],
                      manifest: list[dict] | None = None) -> list[dict]:
    hints = _endpoint_hints(manifest)
    surface = state.get("surface") or []
    verdicts = [e for e in events if e.get("type") == "hunt_verdict"]
    findings = [e for e in events if e.get("type") == "finding"]
    rejects = [e for e in events
               if e.get("type") == "decision" and e.get("phase") == "validate"]

    misses = []
    for ch in challenges:
        if ch.get("solved"):
            continue
        vc = normalize_vuln_class(ch.get("vuln_class") or "")
        hint = hints.get(ch.get("name"), "")
        vc_verdicts = [v for v in verdicts
                       if _about(v, vc, hint, lead_key_only=True)]
        vc_findings = [f for f in findings if _about(f, vc, hint)]
        vc_rejects = [r for r in rejects if _about(r, vc, hint)]
        surface_hit = any(
            _class_of(s) == vc and (not hint or hint in str(s.get("url") or "").lower())
            for s in surface)

        reached: bool | None = None   # surface_reached of the last verdict (hunt branch)
        turns: int | None = None
        if vc_findings and not any(f["detail"].get("confirmed") for f in vc_findings):
            reason = (vc_rejects[-1]["detail"].get("reason")
                      if vc_rejects else "candidate raised, not confirmed")
            cat = "candidate-rejected"
        elif vc_verdicts:
            d = vc_verdicts[-1].get("detail", {})
            turns = d.get("turns_used")
            reached = bool(d.get("surface_reached"))
            why = (d.get("why_no_candidate") or d.get("why_stopped")
                   or d.get("reason") or "")
            tried = d.get("payloads_tried") or []
            if not turns:   # None or 0 — the hunt ran but returned nothing usable
                # Surface the REAL verdict signal instead of a static guess so the 91
                # hunted-empties split into reachability misses (surface_reached=False —
                # the hunter never got to the target) vs weak-lead misses (reached but
                # no candidate). That distinction is the whole point of instrumenting it.
                cat = "hunted-empty"
                parts = [f"surface_reached={reached}"]
                if why:
                    parts.append(f"why={why}")
                if tried:
                    parts.append("tried=" + ", ".join(str(t) for t in tried[:4]))
                reason = "; ".join(parts) or "empty verdict, no signal captured"
            else:
                reason = why or "—"
                if tried:
                    reason = f"{reason} (tried: {', '.join(str(t) for t in tried[:4])})"
                cat = "dispatched-no-candidate"
        elif surface_hit:
            reason = "lead existed but was never hunted (quota/budget)"
            cat = "seen-not-dispatched"
        else:
            reason = "no surface item / lead covered this class"
            cat = "not-seen"
        misses.append({"challenge": ch.get("name"), "vuln_class": vc,
                       "category": cat, "reason": reason,
                       "surface_reached": reached, "turns": turns})
    return misses


def render_miss_md(misses: list[dict]) -> str:
    rollup = {c: 0 for c in CATEGORIES}
    for m in misses:
        rollup[m["category"]] = rollup.get(m["category"], 0) + 1
    lines = ["# miss analysis", "", "## rollup", ""]
    for c in CATEGORIES:
        lines.append(f"- **{c}**: {rollup.get(c, 0)}")
    # hunted-empty split: the diagnostic that separates a reachability miss (the hunter
    # never reached the surface) from a genuine weak-lead miss (reached, no candidate).
    he = [m for m in misses if m["category"] == "hunted-empty"]
    if he:
        reached = sum(1 for m in he if m.get("surface_reached") is True)
        not_reached = sum(1 for m in he if m.get("surface_reached") is False)
        unknown = len(he) - reached - not_reached
        lines += ["",
                  "### hunted-empty breakdown",
                  f"- surface_reached=True (weak-lead / no-payload): {reached}",
                  f"- surface_reached=False (reachability miss): {not_reached}",
                  f"- unknown: {unknown}"]
    lines += ["", "## misses", "",
              "| challenge | class | category | reason |",
              "|---|---|---|---|"]
    for m in sorted(misses, key=lambda x: x["category"]):
        r = (m["reason"] or "").replace("|", "\\|")
        lines.append(f"| {m['challenge']} | {m['vuln_class']} | {m['category']} | {r} |")
    return "\n".join(lines) + "\n"
