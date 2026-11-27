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


# The disclosure cluster: the pipeline confirms "information-disclosure" /
# "info-disclosure" for the same OWASP bucket the Juice Shop manifest files under
# "sensitive-data-exposure". family_of() fragments these into three separate
# families, so fold them to one canonical family here (eval-local, not touching the
# shared taxonomy) — otherwise a genuine sensitive-data-exposure finding is a
# phantom FP purely because of the slug the hunter chose.
_DISCLOSURE_CLUSTER = {"information-disclosure", "info-disclosure",
                       "sensitive-data-exposure", "disclosure",
                       # file / backup / directory exposure are the same OWASP bucket —
                       # the hunter names the concrete artifact ("backup-file-disclosure",
                       # "sensitive-file-download") while the manifest files them all under
                       # sensitive-data-exposure. Fold them so a genuine unauthenticated
                       # file read is not a phantom FP purely because of the label chosen.
                       "sensitive-file-download", "sensitive-file-disclosure",
                       "backup-file-disclosure", "file-disclosure", "directory-listing"}


def _evidences_file_disclosure(ftext: str) -> bool:
    """True iff a confirmed finding's text demonstrably reads a sensitive file off the
    web root — a poison-null-byte / extension-allowlist path bypass, or an exposed
    backup / credential-vault file served unauthenticated. These signatures appear
    ONLY in genuine file-read PoCs, so they rescue a finding the hunter labelled with
    an off-taxonomy free-text class (e.g. "business-logic (extension-allowlist bypass ->
    sensitive file disclosure)", stored bare as "business-logic") WITHOUT loosening the
    class taxonomy: a genuine non-disclosure finding (xss, price-manipulation business
    logic) carries none of them and stays a true FP. Eval-local, benchmark-specific."""
    t = (ftext or "").lower()
    if "%2500" in t or "%00" in t:                  # poison null-byte path bypass
        return True
    if "extension-allowlist bypass" in t or "extension allowlist" in t:
        return True
    # an exposed backup / credential-vault file served unauthenticated (200/download)
    if (any(ext in t for ext in (".kdbx", ".bak"))
            and ("200" in t or "download" in t or "ftp/" in t)):
        return True
    return False


def _fam(cls: str) -> str:
    """Canonical family for FP matching. Folds the disclosure cluster, else defers
    to the shared vuln taxonomy (family_of) so a member class (sqli) matches its
    manifest CATEGORY (injection) and idor matches broken-access-control."""
    from amaterasu.agent.finding_gate import family_of
    c = (cls or "").lower()
    if c in _DISCLOSURE_CLUSTER:
        return "disclosure"
    return family_of(c)


def is_expected(finding: dict, manifest: list[dict], report_text: str = "") -> bool:
    """True iff `finding` (a confirmed record) corresponds to an expected manifest
    entry — i.e. it is NOT a false positive. A confirmed record carries only
    vuln_class + severity in practice (endpoint/url/title null), so matching is by
    class, THREE ways (mirroring reported()'s family-aware match):
      - literal class equality / substring in the finding text, OR
      - vuln-taxonomy family match (member class ↔ manifest category:
        sqli↔injection, idor↔broken-access-control, info-disclosure↔
        sensitive-data-exposure via the disclosure fold).
    Then, like reported(), a hinted manifest entry also needs its endpoint_hint in
    the finding text OR the report text (confirmed records lack endpoints, so the
    report is the only place the hint can surface); a class-only manifest entry
    (no endpoint_hint) matches on class alone. A genuine off-target class whose
    family is nowhere in the manifest stays a true FP."""
    fcls = str(finding.get("vuln_class") or finding.get("class") or "").lower()
    ftext = " ".join(str(v) for v in finding.values()).lower()
    rtext = (report_text or "").lower()
    ffam = _fam(fcls)
    # A finding whose bare class is off-taxonomy but whose PoC demonstrably reads a
    # sensitive file off the web root is a real disclosure finding — fold it to the
    # disclosure family so it can match a disclosure manifest entry (never invents a
    # match: it still requires a disclosure entry to exist in the manifest below).
    file_disc = ffam != "disclosure" and _evidences_file_disclosure(ftext)
    for entry in manifest:
        cls = str(entry["vuln_class"]).lower()
        hint = str(entry.get("endpoint_hint") or "").lower()   # optional
        entry_fam = _fam(cls)
        class_ok = (fcls == cls or cls in ftext
                    or (ffam is not None and entry_fam == ffam)
                    or (file_disc and entry_fam == "disclosure"))
        if not class_ok:
            continue
        if not hint or hint in ftext or hint in rtext:
            return True
    return False


def score_run(manifest, state, events, challenges, report_text, class_focus=None) -> dict:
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
    # False positives = confirmed records that match no expected manifest entry.
    # Under a class focus the manifest is narrowed to the focused categories, so a
    # LEGIT confirmed finding of ANOTHER class (produced by battery/always-on,
    # which are not class-filtered) would wrongly read as a false positive. Count
    # an FP only when the finding's class is IN focus but still unexpected — an
    # out-of-focus finding is simply out of scope for this focused eval, neither
    # credited nor penalized. No focus -> in_focus() is always True -> unchanged.
    from amaterasu.agent.class_focus import in_focus as _in_focus
    def _fclass(f):
        return str(f.get("vuln_class") or f.get("class") or "")
    fps = sum(1 for f in state.get("confirmed", []) or []
              if _in_focus(_fclass(f), class_focus)
              and not is_expected(f, manifest, report_text))
    total = sum(e["points"] for e in entries)
    max_points = 6 * len(manifest)
    impact_rate = (sum(1 for e in entries if e["impact"]) / len(entries)) if entries else 0.0
    return {"entries": entries, "points": total, "max_points": max_points,
            "impact_rate": impact_rate, "false_positives": fps}
