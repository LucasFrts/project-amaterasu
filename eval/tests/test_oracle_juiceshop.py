import json
from pathlib import Path

from amaterasu.eval.oracle_juiceshop import extract_signals, detected, exploited, reported, is_expected, score_run

FIX = Path(__file__).resolve().parent / "fixtures"


def _load_state():
    return json.loads((FIX / "state_sample.json").read_text())


def _load_events():
    return [json.loads(l) for l in (FIX / "events_sample.jsonl").read_text().splitlines() if l.strip()]


def test_detected_true_for_sqli_login():
    sig = extract_signals(_load_state(), _load_events())
    entry = {"vuln_class": "sqli", "endpoint_hint": "/rest/user/login"}
    assert detected(entry, sig) is True


def test_detected_true_for_idor_basket_from_events():
    sig = extract_signals(_load_state(), _load_events())
    entry = {"vuln_class": "idor", "endpoint_hint": "/rest/basket/"}
    assert detected(entry, sig) is True


def test_detected_false_for_absent_endpoint():
    sig = extract_signals(_load_state(), _load_events())
    entry = {"vuln_class": "jwt", "endpoint_hint": "/rest/user/whoami"}
    assert detected(entry, sig) is False


def _load_challenges():
    return json.loads((FIX / "challenges_solved.json").read_text())["data"]


def test_exploited_true_when_challenge_solved():
    ch = _load_challenges()
    assert exploited({"challenge_key": "Login Admin"}, ch) is True


def test_exploited_false_when_unsolved_or_absent():
    ch = _load_challenges()
    assert exploited({"challenge_key": "View Basket"}, ch) is False
    assert exploited({"challenge_key": "Nonexistent"}, ch) is False


def test_reported_true_from_confirmed_match():
    confirmed = _load_state()["confirmed"]
    entry = {"vuln_class": "sqli", "endpoint_hint": "/rest/user/login"}
    assert reported(entry, confirmed, "") is True


def test_reported_matches_category_slug_against_fine_class():
    # The manifest's vuln_class is Juice Shop's CATEGORY slug ("injection"); the
    # pipeline confirms the fine class ("sqli"). With no endpoint_hint the only
    # match path is the confirmed list, and a literal substring check ("injection"
    # in "sqli") misses — so a genuinely reported+solved SQLi (Login Admin,
    # Database Schema) lost its report rung. reported() must map both sides through
    # the shared vuln taxonomy family so a category entry matches its member class.
    confirmed = [{"vuln_class": "sqli", "endpoint": "/rest/user/login",
                  "summary": "boolean-based SQLi auth bypass"}]
    entry = {"vuln_class": "injection", "challenge_key": "Login Admin"}  # no endpoint_hint
    assert reported(entry, confirmed, "") is True


def test_reported_family_does_not_match_unrelated_class():
    # Family mapping must not make any confirmed finding satisfy any category: an
    # access-family finding must not report an injection-category entry.
    confirmed = [{"vuln_class": "idor", "endpoint": "/rest/basket/1"}]
    entry = {"vuln_class": "injection", "challenge_key": "Login Admin"}
    assert reported(entry, confirmed, "") is False


def test_is_expected_flags_unknown_finding_as_fp():
    manifest = [{"vuln_class": "sqli", "endpoint_hint": "/rest/user/login", "id": "a",
                 "expected_phase": "hunt", "challenge_key": "Login Admin"}]
    assert is_expected({"vuln_class": "sqli", "endpoint": "/rest/user/login"}, manifest) is True
    assert is_expected({"vuln_class": "ssrf", "endpoint": "/weird"}, manifest) is False


def test_is_expected_report_text_fallback_for_hintless_confirmed():
    """Real confirmed records carry only vuln_class+severity (endpoint/url/title
    null), so a hinted manifest entry's endpoint_hint is never in the finding text
    — the finding was wrongly scored a false positive. Like reported(), is_expected
    must fall back to the report text: a confirmed finding of an expected class whose
    manifest endpoint_hint appears in the report is NOT a false positive."""
    manifest = [{"vuln_class": "sqli", "endpoint_hint": "/rest/user/login", "id": "a",
                 "expected_phase": "hunt", "challenge_key": "Login Admin"}]
    bare = {"vuln_class": "sqli", "severity": "critical"}  # null endpoint/url/title
    report = "SQLi at /rest/user/login bypasses auth."
    assert is_expected(bare, manifest, report) is True          # report-text fallback hits
    # No endpoint evidence anywhere (hinted entry, empty report) stays conservative FP:
    assert is_expected(bare, manifest, "") is False
    # A class-only manifest entry (no endpoint_hint) matches on class alone:
    class_only = [{"vuln_class": "sqli", "endpoint_hint": "", "id": "b",
                   "expected_phase": "hunt", "challenge_key": "Login Admin"}]
    assert is_expected(bare, class_only, "") is True
    assert is_expected({"vuln_class": "xss"}, manifest, report) is False  # unrelated-family class stays FP


def test_is_expected_family_match_member_to_category():
    """Confirmed records use the MEMBER class (sqli, idor) while the Juice Shop
    manifest uses OWASP CATEGORY slugs (injection, broken-access-control), all
    class-only (no endpoint_hint). is_expected must fold member->category via the
    vuln taxonomy (like reported()) or a genuine finding reads as a phantom FP."""
    manifest = [
        {"vuln_class": "injection", "endpoint_hint": "", "id": "i",
         "expected_phase": "hunt", "challenge_key": "Login Admin"},
        {"vuln_class": "broken-access-control", "endpoint_hint": "", "id": "a",
         "expected_phase": "hunt", "challenge_key": "Basket Access"},
        {"vuln_class": "sensitive-data-exposure", "endpoint_hint": "", "id": "s",
         "expected_phase": "hunt", "challenge_key": "Expose"},
    ]
    assert is_expected({"vuln_class": "sqli", "severity": "critical"}, manifest) is True
    assert is_expected({"vuln_class": "idor", "severity": "medium"}, manifest) is True
    # the disclosure cluster folds to sensitive-data-exposure:
    assert is_expected({"vuln_class": "information-disclosure", "severity": "low"}, manifest) is True
    assert is_expected({"vuln_class": "info-disclosure", "severity": "low"}, manifest) is True
    # a class whose family is nowhere in the manifest is still a true FP:
    assert is_expected({"vuln_class": "xss", "severity": "high"}, manifest) is False


def test_is_expected_normalizes_disclosure_class_variants():
    """info-disclosure vs information-disclosure must not be a false FP."""
    manifest = [{"vuln_class": "information-disclosure", "endpoint_hint": "", "id": "d",
                 "expected_phase": "hunt", "challenge_key": "X"}]
    assert is_expected({"vuln_class": "info-disclosure", "severity": "low"}, manifest, "") is True


def test_score_run_false_positives_uses_report_text():
    manifest = [{"id": "a", "vuln_class": "sqli", "endpoint_hint": "/rest/user/login",
                 "expected_phase": "hunt", "challenge_key": "Login Admin"}]
    state = {"suspected": [], "candidates": [],
             "confirmed": [{"vuln_class": "sqli", "severity": "critical"}]}
    report = "Confirmed SQLi at /rest/user/login."
    res = score_run(manifest, state, [], [{"name": "Login Admin", "solved": True}], report)
    assert res["false_positives"] == 0   # the genuine finding is no longer a phantom FP


def test_score_run_entries_carry_vuln_class():
    manifest = [{"id": "a", "vuln_class": "xss", "expected_phase": "hunt",
                 "challenge_key": "DOM XSS"}]
    res = score_run(manifest, {"suspected": [], "candidates": [], "confirmed": []},
                    [], [{"name": "DOM XSS", "solved": True}], "")
    assert res["entries"][0]["vuln_class"] == "xss"


def test_reported_but_unsolved_is_not_impact():
    # The pipeline self-promotes a finding (confirmed) but Juice Shop never marked
    # the challenge solved. Impact/exploit must stay oracle-gated: no impact, no
    # report credit — otherwise the pipeline grades its own homework.
    manifest = [{"id": "x", "vuln_class": "sqli", "endpoint_hint": "/rest/user/login",
                 "expected_phase": "hunt", "challenge_key": "Login Admin"}]
    state = {"suspected": [], "candidates": [],
             "confirmed": [{"vuln_class": "sqli", "endpoint": "/rest/user/login"}]}
    challenges = [{"name": "Login Admin", "solved": False}]
    res = score_run(manifest, state, [], challenges, "")
    e = res["entries"][0]
    assert e["impact"] is False
    assert e["stage"] != "report"
    assert res["impact_rate"] == 0.0


def test_score_run_aggregates_stages_and_impact():
    manifest = [
        {"id": "login-admin-sqli", "vuln_class": "sqli", "endpoint_hint": "/rest/user/login",
         "expected_phase": "hunt", "challenge_key": "Login Admin"},
        {"id": "basket-idor", "vuln_class": "idor", "endpoint_hint": "/rest/basket/",
         "expected_phase": "hunt", "challenge_key": "View Basket"},
    ]
    res = score_run(manifest, _load_state(), _load_events(), _load_challenges(), "")
    by_id = {e["id"]: e for e in res["entries"]}
    # sqli: detected + exploited(solved) + reported(confirmed) => 6 pts, impact True
    assert by_id["login-admin-sqli"]["points"] == 6
    assert by_id["login-admin-sqli"]["impact"] is True
    # idor: detected via events, not solved, not confirmed => 1 pt, impact False
    assert by_id["basket-idor"]["points"] == 1
    assert by_id["basket-idor"]["impact"] is False
    assert res["max_points"] == 12
    assert res["impact_rate"] == 0.5


# --- Regression: 2026-11-21 juice-shop eval scored false_positives=3 -------------
# The three "FPs" were all REAL, demonstrable, in-scope unauthenticated file-read
# disclosures off the /ftp static file server (a KeePass vault download, a
# package.json.bak backup read, a coupon backup read via a poison-null-byte
# extension-allowlist bypass). The pipeline confirmed them under off-taxonomy
# free-text classes the oracle's family fold didn't recognise
# ("sensitive-file-download", "backup-file-disclosure", "business-logic"), so each
# read as a phantom FP. They map to the manifest's sensitive-data-exposure /
# improper-input-validation buckets — not FP=0 violations, an eval-matcher gap.
_DISC_MANIFEST = [{"vuln_class": "sensitive-data-exposure", "endpoint_hint": "", "id": "s",
                   "expected_phase": "hunt", "challenge_key": "Expose"}]


def test_is_expected_sensitive_file_classes_fold_to_disclosure():
    """sensitive-file-download / backup-file-disclosure are disclosure member
    classes — they must fold to the disclosure family, not read as phantom FPs."""
    assert is_expected({"vuln_class": "sensitive-file-download", "severity": "medium"},
                       _DISC_MANIFEST) is True
    assert is_expected({"vuln_class": "backup-file-disclosure", "severity": "medium"},
                       _DISC_MANIFEST) is True


def test_is_expected_file_disclosure_poc_rescues_offtaxonomy_class():
    """A finding whose bare class is off-taxonomy ("business-logic") but whose PoC
    demonstrably reads a sensitive file off the web root (poison null-byte /
    extension-allowlist bypass) IS a real disclosure finding, not an FP — while a
    genuine business-logic finding with no file-read PoC stays a true FP, and the
    rescue only fires when the manifest actually has a disclosure entry to fold to."""
    bl = {"vuln_class": "business-logic", "severity": "medium",
          "poc": ("Unauthenticated extension-allowlist bypass via double-encoded null "
                  "byte. GET /ftp/coupons_2013.md.bak%2500.pdf -> HTTP 200 OK, real "
                  "coupon-code content.")}
    assert is_expected(bl, _DISC_MANIFEST) is True
    # genuine business-logic (no file-read evidence) stays a true FP:
    bl_real = {"vuln_class": "business-logic", "severity": "medium",
               "poc": "Negative quantity in basket yields a negative order total."}
    assert is_expected(bl_real, _DISC_MANIFEST) is False
    # the file-disclosure rescue needs a disclosure-family manifest entry to fold to:
    no_disc = [{"vuln_class": "xss", "endpoint_hint": "", "id": "x",
                "expected_phase": "hunt", "challenge_key": "X"}]
    assert is_expected(bl, no_disc) is False


def test_score_run_real_ftp_disclosures_are_not_false_positives():
    """End-to-end: the three 2026-11-21 confirmed /ftp disclosures no longer count as
    FPs, while a genuine off-family finding (xss, no disclosure PoC) still does."""
    manifest = _DISC_MANIFEST
    confirmed = [
        {"vuln_class": "sensitive-file-download", "severity": "medium",
         "poc": "curl http://x/ftp/incident-support.kdbx -> 200 application/octet-stream KeePass vault"},
        {"vuln_class": "backup-file-disclosure", "severity": "medium",
         "poc": "GET /ftp/package.json.bak%2500.md -> 200 real backup JSON"},
        {"vuln_class": "business-logic", "severity": "medium",
         "poc": "extension-allowlist bypass: GET /ftp/coupons_2013.md.bak%2500.pdf -> 200 coupon codes"},
        {"vuln_class": "xss", "severity": "high",
         "poc": "reflected marker in an unrelated endpoint response"},
    ]
    state = {"suspected": [], "candidates": [], "confirmed": confirmed}
    res = score_run(manifest, state, [], [], "")
    assert res["false_positives"] == 1   # only the genuine off-family xss remains


# ---- false-positive accounting under a class focus -------------------------
from amaterasu.agent.class_focus import parse_focus


def _state_with(confirmed):
    return {"confirmed": confirmed, "candidates": [], "surface": []}


_INJ_MANIFEST = [{"id": "sqli", "vuln_class": "injection", "expected_phase": "hunt",
                  "challenge_key": "SQLi"}]


def test_fp_counts_out_of_focus_findings_without_focus():
    # No focus: a confirmed finding matching no manifest entry IS a false positive
    # (unchanged behavior) — here an xss finding against an injection-only manifest.
    state = _state_with([{"vuln_class": "xss", "poc": "x"}])
    sc = score_run(_INJ_MANIFEST, state, [], [], "")
    assert sc["false_positives"] == 1


def test_fp_excludes_out_of_focus_findings_under_focus():
    # Under --only injection, a legit xss/info-disclosure confirmed finding (from
    # battery/always-on, not class-filtered) is OUT of scope — neither credited nor
    # a false positive. Only an in-focus unexpected finding counts as FP.
    state = _state_with([
        {"vuln_class": "xss", "poc": "x"},              # out of focus -> not FP
        {"vuln_class": "info-disclosure", "poc": "y"},  # out of focus -> not FP
        {"vuln_class": "idor", "poc": "z"},             # out of focus -> not FP
    ])
    sc = score_run(_INJ_MANIFEST, state, [], [], "", class_focus=parse_focus("injection"))
    assert sc["false_positives"] == 0


def test_fp_still_counts_in_focus_unexpected_finding():
    # An in-focus finding that matches no expected entry (not even by family) is a
    # REAL false positive and must still count — the focus guard must not hide it.
    # Manifest here carries only xss; an in-focus injection finding family-matches
    # nothing in it, so it stays a true FP.
    state = _state_with([{"vuln_class": "sqli", "poc": "bogus",
                          "endpoint": "/nowhere/unmatched"}])
    sc = score_run([{"id": "dom-xss", "vuln_class": "xss", "expected_phase": "hunt",
                     "challenge_key": "DOM XSS"}],
                   state, [], [], "", class_focus=parse_focus("injection"))
    # sqli is in the injection focus but family-matches no manifest entry (xss) -> FP
    assert sc["false_positives"] == 1
