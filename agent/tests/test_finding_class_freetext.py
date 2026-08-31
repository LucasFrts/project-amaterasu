"""One measured run promoted the SAME SQL injection five times, because the
hunter labelled it differently each lap: "sqli", "sqli (authentication bypass)",
"sql injection (authentication bypass)", "sql injection (authentication bypass →
admin account takeover)". The dedup gate keys on (family, endpoint), and every
free-text label normalized to itself — so each variant formed its own family and
nothing deduped. The scorecard inflated.

canonical_finding_class must read the CLASS out of a free-text label."""
from __future__ import annotations

import pytest

from amaterasu.agent.finding_gate import (canonical_finding_class,
                                          is_duplicate_finding)


@pytest.mark.parametrize("label,expected", [
    # verbatim labels from the 2026-08-31 run
    ("sqli", "sqli"),
    ("sqli (authentication bypass)", "sqli"),
    ("sql injection (authentication bypass)", "sqli"),
    ("sql injection (union, statement-level)", "sqli"),
    ("sql injection (authentication bypass → admin account takeover)", "sqli"),
    ("nosql injection (mongodb)", "nosqli"),
    # other shapes a hunter writes
    ("IDOR on /api/basket/{id}", "idor"),
    ("Reflected XSS in search", "xss"),
    ("cross-site scripting", "xss"),
    ("server-side request forgery", "ssrf"),
    ("command injection", "command-injection"),
    ("broken access control (horizontal)", "auth-bypass"),
])
def test_free_text_labels_collapse_to_the_canonical_class(label, expected):
    assert canonical_finding_class(label) == expected


@pytest.mark.parametrize("label", [
    "unauthenticated_file_upload_dead_lead",
    "some-novel-thing",
    "",
])
def test_unknown_labels_pass_through_rather_than_guessing(label):
    # Guessing a class for an unrecognized label would silently merge distinct
    # findings; passing through keeps them separate, which is the safe direction.
    out = canonical_finding_class(label)
    assert out not in ("sqli", "xss", "idor")


def test_the_five_sqli_labels_from_the_run_dedup_to_one_finding():
    confirmed = [{"vuln_class": "sqli",
                  "poc": "POST /rest/user/login HTTP/1.1"}]
    for label in ["sqli (authentication bypass)",
                  "sql injection (authentication bypass)",
                  "sql injection (authentication bypass → admin account takeover)",
                  "sql injection (union, statement-level)"]:
        cand = {"vuln_class": label, "poc": "POST /rest/user/login HTTP/1.1"}
        assert is_duplicate_finding(cand, confirmed) is True, label


def test_the_same_class_on_a_different_endpoint_is_still_its_own_finding():
    confirmed = [{"vuln_class": "sqli", "poc": "POST /rest/user/login HTTP/1.1"}]
    other = {"vuln_class": "sql injection (union)",
             "poc": "GET /rest/products/search?q=x HTTP/1.1"}
    assert is_duplicate_finding(other, confirmed) is False
