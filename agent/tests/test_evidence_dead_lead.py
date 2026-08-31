"""A measured run promoted a candidate whose own class label was
`unauthenticated_file_upload_dead_lead`: the hunter concluded the lead was dead
and still emitted it as a candidate, which then spent a validate turn (and, for
impact classes, a forced senior consult) to reject it.

The evidence gate is the right place to stop it: a candidate that declares itself
not-a-finding has no evidence to weigh."""
from __future__ import annotations

import pytest

from amaterasu.agent import evidence as evidence_mod

_PROBE = {"request": "GET /api/upload HTTP/1.1\nHost: localhost\n",
          "response": "HTTP/1.1 404 Not Found\n"}


def _gate(vuln_class):
    cand = dict(_PROBE, vuln_class=vuln_class)
    return evidence_mod.gate(cand, lambda h: True)


@pytest.mark.parametrize("label", [
    "unauthenticated_file_upload_dead_lead",
    "xss-dead-lead",
    "sqli (not vulnerable)",
    "idor - no vulnerability found",
    "ssrf false positive",
    "rce (not exploitable)",
])
def test_a_self_declared_dead_lead_is_never_a_candidate(label):
    g = _gate(label)
    assert g["verdict"] == "hypothesis"
    assert g["reason"] == "self_declared_dead"


@pytest.mark.parametrize("label", [
    "sqli",
    "sql injection (authentication bypass)",
    "xss",
    "idor",
    "business-logic",
    "deserialization",
])
def test_real_candidates_are_untouched(label):
    assert _gate(label)["verdict"] == "candidate"


def test_a_class_naming_a_defence_it_defeated_still_promotes():
    # "waf-bypass" / "auth-bypass" contain no negation — the guard must key on the
    # candidate declaring ITSELF dead, not on any word that looks negative.
    assert _gate("auth-bypass")["verdict"] == "candidate"
    assert _gate("xss (waf bypass)")["verdict"] == "candidate"
