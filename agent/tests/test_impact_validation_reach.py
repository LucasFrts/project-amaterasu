"""impact_validation graded DEAD on two consecutive measured runs: candidates
reached the 7-Q gate and it produced nothing. Root cause was its class matcher —
an exact-string set of 7 canonical tokens against labels the hunter actually
writes ("sql injection (authentication bypass)", "account-takeover", "IDOR on
/api/basket"). These tests pin the family matcher, and that a skip is now
attributable rather than silent."""
from __future__ import annotations

import pytest

from amaterasu.agent.impact_validation import _is_authz, skip_reason


@pytest.mark.parametrize("label", [
    "idor",
    "IDOR",
    "  idor  ",
    "IDOR on /api/basket/{id}",
    "bola",
    "broken-object-level-authorization",
    "bac",
    "broken-access-control",
    "access-control",
    "broken access control (horizontal)",
    "privilege-escalation",
    "privilege escalation to admin",
    "account-takeover",
    "ato",
    "auth-bypass",
    "sql injection (authentication bypass)",
    "sqli (authentication bypass)",
    "authorization bypass",
])
def test_authz_family_matches_the_labels_hunters_actually_write(label):
    assert _is_authz(label) is True


@pytest.mark.parametrize("label", [
    "xss", "sqli", "sql injection (union, statement-level)", "ssrf",
    "rce", "deserialization", "nosql injection (mongodb)", "business-logic",
    "open-redirect", "", None,
])
def test_non_authz_classes_are_not_dragged_in(label):
    # A false positive here sends replay traffic on every injection candidate.
    assert _is_authz(label) is False


def test_authorization_word_alone_is_not_enough():
    # "authorization header missing" is a config note, not an authz-class finding.
    assert _is_authz("missing authorization header") is False


class _Gate:
    def allowed(self, *a, **k):
        return True


def test_skip_reason_names_why_the_check_did_not_run():
    cand = {"vuln_class": "idor", "url": "http://h/api/1"}
    assert skip_reason(cand, identities=[{"name": "a"}], send_fn=object()) is None
    assert skip_reason(cand, identities=[], send_fn=object()) == "no_identities"
    assert skip_reason(cand, identities=[{"name": "a"}], send_fn=None) == "no_transport"
    assert skip_reason({"vuln_class": "xss"}, identities=[{"name": "a"}],
                       send_fn=object()) == "not_authz"
    assert skip_reason({"vuln_class": "idor"}, identities=[{"name": "a"}],
                       send_fn=object()) == "no_url"
