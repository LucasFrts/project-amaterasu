"""Post-run miss analysis: for each expected-but-unsolved challenge, categorize why
the agent missed it, using ONLY captured events + state (no re-LLM). Quarantined in
eval/ because only the eval oracle knows the expected/solved set."""
from __future__ import annotations

import re

from amaterasu.agent.vuln_catalog import normalize_vuln_class

CATEGORIES = ("not-seen", "seen-not-dispatched", "dispatched-no-candidate",
              "hunted-empty", "candidate-rejected")


def _class_of(x: dict) -> str:
    return normalize_vuln_class(x.get("vuln_class") or "")


# The manifest's vuln_class is Juice Shop's coarse OWASP CATEGORY slug ("injection",
# "sensitive-data-exposure"); the hunter emits the fine member class ("sqli",
# "info-disclosure"). Match by FAMILY, not literal equality — otherwise a hunted
# login-SQLi challenge filed under "injection" never matches its "sqli" verdict and is
# wrongly reported not-seen. Mirrors eval/oracle_juiceshop.py:_fam so the miss report
# and the scorer agree on "same kind of bug".
_DISCLOSURE_CLUSTER = frozenset({"information-disclosure", "info-disclosure",
                                 "sensitive-data-exposure", "disclosure"})


def _fam(cls: str) -> str:
    from amaterasu.agent.finding_gate import family_of
    c = (cls or "").lower()
    if c in _DISCLOSURE_CLUSTER:
        return "disclosure"
    return family_of(c)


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


# Generic scaffolding tokens that appear in nearly every lead URL (e.g. "api", "rest")
# and would spuriously "match" unrelated challenges. Dropped from both sides of the
# path-join. Kept deliberately small and explicit so it is reviewable and testable.
PATH_JOIN_STOPWORDS = frozenset({"api", "rest", "the", "and", "for", "with", "via",
                                 "http", "https", "www"})
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _challenge_tokens(name: str) -> set[str]:
    """Lowercase alnum tokens of a challenge display name, minus stopwords and
    tokens of length <= 2."""
    return {t for t in _TOKEN_RE.findall(str(name or "").lower())
            if len(t) > 2 and t not in PATH_JOIN_STOPWORDS}


def _lead_path_tokens(lead_key: str) -> set[str]:
    """Tokens of a `url|param|vuln_class` lead_key. URL-segment tokens get the
    stopword and length<=2 filter; the bare param segment keeps short tokens
    (e.g. "id") since they are load-bearing for a path-join match."""
    parts = str(lead_key or "").split("|")
    url = parts[0].replace("{", " ").replace("}", " ")
    url = _CAMEL_RE.sub(" ", url).lower()
    out = {t for t in _TOKEN_RE.findall(url)
           if len(t) > 2 and t not in PATH_JOIN_STOPWORDS}
    if len(parts) > 1:
        param = _CAMEL_RE.sub(" ", parts[1]).lower()
        out |= {t for t in _TOKEN_RE.findall(param) if t not in PATH_JOIN_STOPWORDS}
    return out


def _name_overlap(challenge_name: str, verdict: dict) -> int:
    """How many load-bearing tokens the challenge name shares with a verdict's
    lead_key path. The sole name<->lead bridge Juice Shop gives us (its manifest
    carries no per-challenge endpoint/param hint for the access/disclosure clusters)."""
    want = _challenge_tokens(challenge_name)
    lk = (verdict.get("detail") or {}).get("lead_key") or ""
    return len(want & _lead_path_tokens(lk))


def _rep_verdict(verdicts: list[dict], challenge_name: str) -> dict:
    """Pick one representative verdict from several attributed to the same challenge,
    deterministically: the lead that best names the challenge, then one that reached the
    surface, then more turns, then the lexicographically smallest lead_key. All
    candidates already belong to this one challenge, so this is a representative choice
    (surface the most on-target, most-engaged lead's reason), not a disambiguation."""
    def key(v):
        d = v.get("detail") or {}
        return (_name_overlap(challenge_name, v), bool(d.get("surface_reached")),
                int(d.get("turns_used") or 0),
                "" if d.get("lead_key") is None else str(d.get("lead_key")))
    # overlap desc, reached desc, turns desc, lead_key asc
    return sorted(verdicts,
                  key=lambda v: (-key(v)[0], not key(v)[1], -key(v)[2], key(v)[3]))[0]


def _assign_verdicts(metas: list[dict]) -> dict[int, str]:
    """Globally assign each hunted verdict to AT MOST ONE challenge.

    Each verdict is eligible for every same-family (+ endpoint-hint-satisfied)
    challenge. When a verdict is eligible for exactly ONE challenge it is that
    challenge's (there is nowhere else for it to go). When it is eligible for SEVERAL —
    the case a coarse manifest class creates, Juice Shop filing ten unrelated bugs under
    one "auth-bypass"/"sensitive-data-exposure" slug so every lead is a candidate for
    every challenge — it is credited only to its UNIQUE top name-overlap challenge
    (``basket`` -> "Manipulate Basket"); a lead contested equally between two
    differently-named challenges, or matching none by name, is left unassigned rather
    than wrongly borrowed. This is what stops the whole pool collapsing to one dead-end
    "none matched uniquely by name" verdict. Returns {id(verdict): challenge_name}."""
    # verdict identity -> list of (overlap, challenge_name) over its candidate challenges
    cand: dict[int, list[tuple[int, str]]] = {}
    for m in metas:
        name = m["name"]
        for v in m["verdicts"]:
            cand.setdefault(id(v), []).append((_name_overlap(name, v), name))
    assigned: dict[int, str] = {}
    for vid, scores in cand.items():
        if len(scores) == 1:        # eligible for a single challenge -> it owns the lead
            assigned[vid] = scores[0][1]
            continue
        top = max(s for s, _ in scores)
        if top <= 0:                # named no candidate challenge -> unassigned
            continue
        winners = {n for s, n in scores if s == top}
        if len(winners) == 1:       # unique best-named challenge wins the lead
            assigned[vid] = next(iter(winners))
    return assigned


def _about(ev: dict, vc: str, hint: str, *, lead_key_only: bool = False) -> bool:
    """Does this event concern the challenge's (vuln_class, endpoint)? With no hint it
    is class-only. With a hint the event must name that endpoint, so one endpoint's
    verdict/finding/reason never stands in for another endpoint of the same class."""
    d = ev.get("detail") or {}
    if _fam(_class_of(d)) != _fam(vc):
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
    # The live Juice Shop /api/Challenges objects carry name + solved but NOT
    # vuln_class (that slug lives only in the manifest, keyed challenge_key==name).
    # Resolve the challenge's class from the manifest so every miss is bucketed by
    # its real class instead of collapsing into one classless pool — the bug that
    # made the 2026-11-04 run report 83/85 misses as "ambiguous, none matched".
    class_by_key: dict[str, str] = {}
    for e in manifest or []:
        k = e.get("challenge_key")
        if k and k not in class_by_key:
            class_by_key[k] = e.get("vuln_class") or ""
    surface = state.get("surface") or []
    verdicts = [e for e in events if e.get("type") == "hunt_verdict"]
    findings = [e for e in events if e.get("type") == "finding"]
    rejects = [e for e in events
               if e.get("type") == "decision" and e.get("phase") == "validate"]

    # Pass 1 — gather per-challenge context (class/hint-eligible verdicts, findings,
    # rejects, surface) for every unsolved challenge.
    metas: list[dict] = []
    for ch in challenges:
        if ch.get("solved"):
            continue
        vc = normalize_vuln_class(
            ch.get("vuln_class") or class_by_key.get(ch.get("name")) or "")
        hint = hints.get(ch.get("name"), "")
        metas.append({
            "ch": ch,
            "name": ch.get("name"),
            "vc": vc,
            "hint": hint,
            "verdicts": [v for v in verdicts
                         if _about(v, vc, hint, lead_key_only=True)],
            "findings": [f for f in findings if _about(f, vc, hint)],
            "rejects": [r for r in rejects if _about(r, vc, hint)],
            "surface_hit": any(
                _fam(_class_of(s)) == _fam(vc)
                and (not hint or hint in str(s.get("url") or "").lower())
                for s in surface),
        })

    # Pass 2 — globally assign each verdict to its unique best-named challenge, so a
    # coarse-class pool of unrelated challenges no longer collapses to one dead-end
    # "none matched uniquely by name" verdict (every lead a candidate for every
    # challenge). Only an uncontested name bridge credits a lead to a challenge.
    assigned = _assign_verdicts(metas)

    misses = []
    for m in metas:
        vc, hint = m["vc"], m["hint"]
        vc_verdicts = m["verdicts"]
        vc_findings = m["findings"]
        vc_rejects = m["rejects"]
        mine = [v for v in vc_verdicts if assigned.get(id(v)) == m["name"]]

        reached: bool | None = None   # surface_reached of the last verdict (hunt branch)
        turns: int | None = None
        if vc_findings and not any(f["detail"].get("confirmed") for f in vc_findings):
            reason = (vc_rejects[-1]["detail"].get("reason")
                      if vc_rejects else "candidate raised, not confirmed")
            cat = "candidate-rejected"
        elif mine:
            # One or more leads uniquely name-match this challenge: report the real
            # verdict signal from a deterministic representative (a same-challenge tie
            # is not ambiguity).
            d = _rep_verdict(mine, m["name"]).get("detail", {})
            turns = d.get("turns_used")
            reached = bool(d.get("surface_reached"))
            why = (d.get("why_no_candidate") or d.get("why_stopped")
                   or d.get("reason") or "")
            tried = d.get("payloads_tried") or []
            if not turns:   # None or 0 — the hunt ran but returned nothing usable
                # Surface the REAL verdict signal instead of a static guess so the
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
        elif vc_verdicts:
            # The class WAS hunted but no lead uniquely names this specific challenge
            # (coarse-class pool shared across several unrelated challenges). Report the
            # honest aggregate coverage — leads hunted + how many reached surface —
            # instead of borrowing one lead's reason or hiding the coverage behind a
            # dead-end string. The class-level effort is real and must stay visible.
            n = len(vc_verdicts)
            r = sum(1 for v in vc_verdicts
                    if (v.get("detail") or {}).get("surface_reached"))
            reached = r > 0
            turns = None
            reason = (f"{vc} class hunted ({n} lead{'s' if n != 1 else ''}, "
                      f"{r} reached surface); no lead names this challenge "
                      "(shared coarse-class pool)")
            cat = ("dispatched-no-candidate"
                   if any((v.get("detail") or {}).get("turns_used")
                          for v in vc_verdicts)
                   else "hunted-empty")
        elif m["surface_hit"]:
            reason = "lead existed but was never hunted (quota/budget)"
            cat = "seen-not-dispatched"
        else:
            reason = "no surface item / lead covered this class"
            cat = "not-seen"
        misses.append({"challenge": m["name"], "vuln_class": vc,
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
