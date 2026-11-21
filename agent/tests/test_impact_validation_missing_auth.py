"""Regression (19% eval, sha 64f95da): impact_validation ran only 3 impact_checks
while 11 authz-adjacent candidates were skipped `not_authz`. The matcher was
INCONSISTENT on the same missing-auth BAC class: a candidate labelled
"information-disclosure / broken-access-control (missing auth on admin endpoint)"
RAN (matched the "access control" phrase), but the twin
"missing-authentication / sensitive info disclosure (admin config endpoint unauth)"
was SKIPPED — identical vulnerability, different free-text wording.

impact_check is evidence-only and FP-safe (the own/cross/unauth replay + the
spoof/method-version arms confirm only on a real per-identity differential; the 7-Q
gate still owns promote), and costs bounded replay traffic, no LLM tokens — so
recognizing the missing-auth/BAC/IDOR family is a pure win that also feeds the
deterministic arms (spoof_header/method_version/mass_assign) that hang off `_run`.
"""
from amaterasu.agent import impact_validation as iv


def test_missing_authentication_phrasings_are_authz():
    # the exact candidate string that was wrongly skipped in the live run
    assert iv._is_authz(
        "missing-authentication / sensitive info disclosure (admin config endpoint unauth") is True
    assert iv._is_authz("missing authentication on admin endpoint") is True
    assert iv._is_authz("unauthenticated access to internal endpoint") is True


def test_existing_bac_phrasing_still_authz():
    # the twin that already worked must keep working
    assert iv._is_authz(
        "information-disclosure / broken-access-control (missing auth on admin endpoint)") is True


def test_forced_browsing_and_insecure_direct_object_are_authz():
    assert iv._is_authz("forced browsing to another user's order") is True
    assert iv._is_authz("insecure direct object reference on /api/Cards") is True


def test_injection_labels_still_not_authz():
    # must NOT start matching payload-fuzz classes — the replay oracle can't prove them
    assert iv._is_authz("xss") is False
    assert iv._is_authz("reflected cross-site scripting") is False
    assert iv._is_authz("sql_injection (union-based, read impact)") is False
    assert iv._is_authz("") is False


def test_sqli_authentication_bypass_still_authz():
    # the documented case: a SQLi that YIELDS an auth bypass — the unauth replay is
    # the impact evidence. Must remain authz (guard against the widening breaking it).
    assert iv._is_authz("sql injection (authentication bypass)") is True
