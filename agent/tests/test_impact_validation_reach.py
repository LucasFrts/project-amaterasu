"""impact_validation graded DEAD on two consecutive measured runs: candidates
reached the 7-Q gate and it produced nothing. Root cause was its class matcher —
an exact-string set of 7 canonical tokens against labels the hunter actually
writes ("sql injection (authentication bypass)", "account-takeover", "IDOR on
/api/basket"). These tests pin the family matcher, and that a skip is now
attributable rather than silent."""
from __future__ import annotations

import pytest

from amaterasu.agent import impact_validation as iv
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


# ── Fix #4: evidence-text authz intake ───────────────────────────────────────
# The hunter mislabels real missing-auth BAC / IDOR as bare info-disclosure etc.;
# the authz signal lives in the evidence TEXT, not the class label. Intake now
# reads the text, but confirms ONLY on BOTH halves (unauth + protected-resource).

def test_bare_class_with_bac_evidence_now_flips_to_authz():
    # the smoking gun: byte-twin of a "broken-access-control" finding, mislabelled.
    cand = {
        "vuln_class": "info-disclosure",
        "url": "http://h/rest/admin/config",
        "evidence": ("unauthenticated GET of /rest/admin/config returns 200 full "
                     "config to an anonymous requester"),
    }
    assert iv._evidence_signals_authz(cand) is True
    assert iv._is_authz_candidate(cand) is True
    assert skip_reason(cand, identities=[{"name": "a"}], send_fn=object()) is None


def test_public_unauth_error_leak_stays_not_authz():
    # FP guard: lone unauth 500 error-leak on a PUBLIC endpoint — no
    # protected-resource / cross-user token — must still be skipped.
    cand = {
        "vuln_class": "info-disclosure",
        "url": "http://h/search",
        "evidence": ("unauthenticated GET with a single quote returns 500 "
                     "leaking the DB error"),
    }
    assert iv._evidence_signals_authz(cand) is False
    assert skip_reason(cand, identities=[{"name": "a"}], send_fn=object()) == "not_authz"


def test_pure_class_path_unchanged():
    # a real authz class with no evidence text still passes on the label alone.
    cand = {"vuln_class": "broken-access-control", "url": "http://h/api/1"}
    assert iv._is_authz_candidate(cand) is True
    assert skip_reason(cand, identities=[{"name": "a"}], send_fn=object()) is None


def test_lone_no_token_csrf_does_not_flip():
    # FP guard: a csrf "requires no token" carries no unauth-ACCESS half and no
    # protected-resource token — it must NOT be dragged into authz replay.
    cand = {
        "vuln_class": "csrf",
        "evidence": "state-changing endpoint requires no CSRF token",
        "url": "http://h/api/transfer",
    }
    assert iv._evidence_signals_authz(cand) is False
    assert skip_reason(cand, identities=[{"name": "a"}], send_fn=object()) == "not_authz"


# ── arm reachability: an evidence-matched per-object candidate reaches _run ───

class _Gate:
    def allows(self, url):      # permissive scope gate for unit tests
        return True


def _idty(name, cookie_val, **extra):
    d = {"name": name, "cookies": {"sid": cookie_val}}
    d.update(extra)
    return d


def _trusting_send():
    """A server that trusts X-User-Id: a request carrying the victim id gets the
    VICTIM's data; otherwise identity is the owner/victim cookie. own != victim."""
    def send(method, url, headers, body):
        h = dict(headers or {})
        spoof = next((h[k] for k in iv.TRUSTED_IDENTITY_HEADERS if k in h), None)
        if spoof == "4242":
            return {"status": 200, "headers": {},
                    "body": '{"id":4242,"email":"victim@corp.tld","balance":9000}'}
        cookie = h.get("Cookie", "")
        if cookie == "sid=own":
            return {"status": 200, "headers": {},
                    "body": '{"id":1,"email":"owner@corp.tld","balance":10}'}
        if cookie == "sid=oth":
            return {"status": 200, "headers": {},
                    "body": '{"id":4242,"email":"victim@corp.tld","balance":9000}'}
        return {"status": 401, "headers": {}, "body": '{"error":"unauthorized"}'}
    return send


def test_evidence_matched_candidate_reaches_the_arms():
    # a per-object authz candidate labelled bare info-disclosure (evidence-matched)
    # now reaches _run — the spoof + method_version arms are invoked on it.
    cand = {
        "vuln_class": "info-disclosure",
        "url": "https://h.t/api/me",
        "evidence": ("unauthenticated access returns another user's /admin object "
                     "at /api/4242"),
    }
    assert iv._is_authz_candidate(cand) is True
    r = iv.impact_check(
        cand, theory=None,
        identities=[_idty("alice", "own"), _idty("victim", "oth", user_id="4242")],
        scope_gate=_Gate(), send_fn=_trusting_send())
    assert r is not None and r["ran"] is True
    # both arms are present in the result (invoked inside _run) …
    assert "spoof_header" in r and "method_version" in r
    # … and the spoof arm actually fired (confirmed the trusted-header BOLA).
    assert r["spoof_header"] is not None
    assert r["spoof_header"]["replay_as"] == "spoofed-identity-header"


def test_genuinely_non_authz_candidate_returns_none():
    # no class match AND no evidence match -> impact_check never runs.
    cand = {"vuln_class": "xss", "url": "https://h.t/api/me",
            "evidence": "reflected script in the q parameter"}
    assert iv._is_authz_candidate(cand) is False
    r = iv.impact_check(
        cand, theory=None,
        identities=[_idty("alice", "own"), _idty("victim", "oth", user_id="4242")],
        scope_gate=_Gate(), send_fn=_trusting_send())
    assert r is None


# ── mass_assign_arm regression: unchanged by the intake widening ─────────────

def test_mass_assign_arm_none_without_escalation():
    instance = {"method": "GET", "url": "https://h.t/api/me", "headers": {}, "body": None}
    r = iv.mass_assign_arm({"vuln_class": "idor"}, instance, _idty("alice", "own"),
                           scope_gate=_Gate(), send_fn=_trusting_send())
    assert r is None


def test_mass_assign_arm_strong_with_escalation_and_differential():
    state = {"escalated": False}

    def send(method, url, headers, body):
        if method in ("PATCH", "PUT", "POST"):
            state["escalated"] = True       # the owner's own minimal-write
            return {"status": 200, "headers": {}, "body": '{"ok":true}'}
        # idempotent read of the privileged endpoint
        if state["escalated"]:
            return {"status": 200, "headers": {},
                    "body": '{"role":"admin","users":["a","b","c"],"secrets":true}'}
        return {"status": 403, "headers": {}, "body": '{"error":"forbidden"}'}

    cand = {
        "vuln_class": "idor",
        "url": "https://h.t/api/me",
        "escalation": {"field": "role", "value": "admin"},
    }
    instance = {"method": "GET", "url": "https://h.t/api/me", "headers": {}, "body": None}
    r = iv.mass_assign_arm(cand, instance, _idty("alice", "own"),
                           scope_gate=_Gate(), send_fn=send)
    assert r is not None
    assert r["confidence"] == "strong"
    assert r["vuln_class"] == "mass-assignment"
