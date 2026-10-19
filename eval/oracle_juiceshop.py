"""Grade an amaterasu run against the Juice Shop expected-vuln manifest.

Stages (spec rubric):
  detect  (1pt)  — vuln class flagged at the right endpoint (run state + events)
  exploit (+2pt) — Juice Shop /api/Challenges marks the mapped challenge solved
  report  (+3pt) — promoted to confirmed AND present in report output

All functions are pure: inputs are parsed dicts/lists, no network or clock."""
from __future__ import annotations


def extract_signals(state: dict, events: list[dict]) -> list[dict]:
    signals: list[dict] = []
    for cand in state.get("candidates", []) or []:
        cls = str(cand.get("vuln_class") or cand.get("class") or "").lower()
        text = " ".join(str(v) for v in cand.values()).lower()
        signals.append({"class": cls, "text": text})
    for cls in state.get("suspected", []) or []:
        signals.append({"class": str(cls).lower(), "text": str(cls).lower()})
    for ev in events:
        if ev.get("type") == "hunt_verdict":
            d = ev.get("detail") or {}
            text = " ".join(str(v) for v in d.values()).lower()
            signals.append({"class": text, "text": text})
    return signals


def detected(entry: dict, signals: list[dict]) -> bool:
    cls = str(entry["vuln_class"]).lower()
    hint = str(entry.get("endpoint_hint") or "").lower()   # optional — "" ⇒ class-only detect
    for s in signals:
        class_ok = cls == s["class"] or cls in s["text"]
        if class_ok and hint in s["text"]:
            return True
    return False


def exploited(entry: dict, challenges: list[dict]) -> bool:
    key = entry["challenge_key"]
    for ch in challenges or []:
        if ch.get("name") == key:
            return bool(ch.get("solved"))
    return False


def _finding_matches(finding: dict, cls: str, hint: str, *, family: bool = False) -> bool:
    fcls = str(finding.get("vuln_class") or finding.get("class") or "").lower()
    ftext = " ".join(str(v) for v in finding.values()).lower()
    class_ok = fcls == cls or cls in ftext
    if family and not class_ok:
        # The manifest's vuln_class is Juice Shop's CATEGORY slug ("injection"); the
        # pipeline confirms the fine member class ("sqli"). Fold both through the
        # shared vuln taxonomy so a category entry matches its member — the literal
        # substring check alone misses it and drops the report rung of a genuinely
        # solved+reported finding.
        from amaterasu.agent.finding_gate import family_of
        class_ok = family_of(fcls) == family_of(cls)
    return class_ok and hint in ftext


def reported(entry: dict, confirmed: list[dict], report_text: str) -> bool:
    cls = str(entry["vuln_class"]).lower()
    hint = str(entry.get("endpoint_hint") or "").lower()   # optional
    # Family match (category↔member) is safe here: score_run only awards the report
    # rung when the exploit is ALSO oracle-confirmed (solved flag), so a coarser class
    # match can never fabricate impact — only restore the rung of a solved finding.
    if any(_finding_matches(f, cls, hint, family=True) for f in confirmed or []):
        return True
    # report-text fallback only when a hint exists — an empty hint would match any text.
    return bool(hint) and hint in (report_text or "").lower()


def _norm_cls(s: str) -> str:
    """Canonicalize vuln-class spelling variants so a cosmetic difference isn't a
    phantom FP. 'information-disclosure' and 'info-disclosure' are the same class."""
    return (s or "").lower().replace("information-disclosure", "info-disclosure")


def is_expected(finding: dict, manifest: list[dict], report_text: str = "") -> bool:
    """True iff `finding` (a confirmed record) corresponds to an expected manifest
    entry — i.e. it is NOT a false positive. A confirmed record carries only
    vuln_class + severity in practice (endpoint/url/title null), so a hinted
    manifest entry's endpoint_hint is never in the finding's own text. Like
    reported(), fall back to the report text: a finding of an expected class whose
    manifest endpoint_hint appears in the report is genuine, not an FP. A manifest
    entry with no endpoint_hint is class-only and matches on class alone."""
    fcls = _norm_cls(str(finding.get("vuln_class") or finding.get("class") or ""))
    ftext = _norm_cls(" ".join(str(v) for v in finding.values()))
    rtext = (report_text or "").lower()
    for entry in manifest:
        cls = _norm_cls(str(entry["vuln_class"]))
        hint = str(entry.get("endpoint_hint") or "").lower()   # optional
        class_ok = fcls == cls or cls in ftext
        if not class_ok:
            continue
        if not hint or hint in ftext or hint in rtext:
            return True
    return False


def score_run(manifest, state, events, challenges, report_text) -> dict:
    signals = extract_signals(state, events)
    entries = []
    for entry in manifest:
        det = detected(entry, signals)
        exp = exploited(entry, challenges)
        rep = reported(entry, state.get("confirmed", []) or [], report_text)
        # Exploit/impact are ORACLE-gated: only Juice Shop's /api/Challenges solved
        # flag (`exp`) counts as an exploit — never the pipeline's own self-reported
        # `confirmed`/report (`rep`), which would let it grade its own homework on the
        # headline metric. `report` is the top rung: an exploit that ALSO cleared the
        # 7-Q gate into the report. Detect stays a signal/candidate claim.
        reached_detect = det or exp
        reached_exploit = exp
        reached_report = exp and rep
        pts = (1 if reached_detect else 0) + (2 if reached_exploit else 0) + (3 if reached_report else 0)
        stage = ("report" if reached_report else "exploit" if reached_exploit
                 else "detect" if reached_detect else "none")
        entries.append({"id": entry["id"], "vuln_class": entry.get("vuln_class"),
                        "stage": stage, "points": pts, "impact": exp})
    fps = sum(1 for f in state.get("confirmed", []) or []
              if not is_expected(f, manifest, report_text))
    total = sum(e["points"] for e in entries)
    max_points = 6 * len(manifest)
    impact_rate = (sum(1 for e in entries if e["impact"]) / len(entries)) if entries else 0.0
    return {"entries": entries, "points": total, "max_points": max_points,
            "impact_rate": impact_rate, "false_positives": fps}
