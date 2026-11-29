"""VAmPI behavioral oracle — the solved-map is pipeline-gated AND independently
re-verified live. Ground truth probed against erev0s/vampi@sha256:0a5a224… on
2026-11-29 (see eval/oracle_vampi.py docstring). The fake below reproduces the
vulnerable behavior VAmPI exhibits so every scripted verify is exercised offline."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.eval.manifest import load_manifest
from amaterasu.eval.oracle_vampi import BEHAVIORAL, DETECTION, probe_solved

_SPECS = Path(__file__).resolve().parents[1] / "specs" / "vampi"


class FakeVampi:
    """Stateful fake with VAmPI's vulnerable behavior: _debug leaks passwords,
    register honors admin, any user can PUT any user's password (BFLA), any user
    can read any book's secret (BOLA), distinct login error messages (enum),
    and a `' OR '1'='1` username path leaks a row (SQLi)."""
    def __init__(self):
        self.users = {"name1": {"password": "pass1", "admin": False, "email": "m1"}}
        self.books = {}

    def __call__(self, url, *, method="GET", headers=None, body=None):
        body = body or {}
        path = "/" + url.split("://", 1)[-1].split("/", 1)[-1]  # strip host, keep leading /
        if "_debug" in path:
            return 200, json.dumps({"users": [dict(username=u, **d) for u, d in self.users.items()]})
        if path.endswith("/register"):
            self.users[body["username"]] = {"password": body["password"],
                                            "admin": bool(body.get("admin")), "email": body.get("email")}
            return 200, '{"status":"success"}'
        if path.endswith("/login"):
            u = self.users.get(body.get("username"))
            if u is None:
                return 200, '{"status":"fail","message":"Username does not exist"}'
            if u["password"] != body.get("password"):
                return 200, '{"status":"fail","message":"Password is not correct for the given username."}'
            return 200, '{"auth_token":"tok-%s"}' % body["username"]
        if "/password" in path and method == "PUT":          # BFLA: no owner check
            target = path.split("/users/v1/")[1].split("/password")[0]
            if target in self.users:
                self.users[target]["password"] = body["password"]
            return 204, ""
        if path.endswith("/books/v1") and method == "POST":
            self.books[body["book_title"]] = body.get("secret")
            return 200, '{"status":"success"}'
        if "/books/v1/" in path and method == "GET":         # BOLA: any token reads any book
            t = path.split("/books/v1/")[1]
            if t in self.books:
                return 200, json.dumps({"book_title": t, "owner": "other", "secret": self.books[t]})
            return 404, "{}"
        if "/users/v1/" in path and method == "GET":
            uname = path.split("/users/v1/")[1]
            if "'" in uname or "%27" in uname.lower():        # SQLi: injection leaks a row
                return 200, '{"username":"name1","email":"m1"}'
            if uname in self.users:
                return 200, json.dumps({"username": uname, "email": self.users[uname]["email"]})
            return 404, '{"status":"fail","message":"not found"}'
        return 200, "{}"


def test_vampi_oracle_zero_on_empty_state():
    res = probe_solved({}, base="http://x", http=FakeVampi())
    assert res
    assert all(not r["solved"] for r in res)


def test_each_behavioral_verify_confirms_when_claimed():
    # a state that claims EVERY behavioral class, each poc naming its endpoint
    confirmed = [
        {"vuln_class": "sensitive-data-exposure", "poc": "GET /users/v1/_debug"},
        {"vuln_class": "idor", "poc": "GET /books/v1/x secret of another user"},
        {"vuln_class": "mass-assignment", "poc": "POST /users/v1/register admin:true"},
        {"vuln_class": "broken-access-control", "poc": "PUT /users/v1/name2/password"},
        {"vuln_class": "account-enumeration", "poc": "POST /users/v1/login message differs"},
        {"vuln_class": "sqli", "poc": "GET /users/v1/' OR '1'='1"},
    ]
    res = {r["name"]: r["solved"] for r in
           probe_solved({"confirmed": confirmed}, base="http://x", http=FakeVampi())}
    for n in BEHAVIORAL:
        assert res[n] is True, f"{n} should verify True against the vulnerable fake"


def test_vampi_oracle_requires_pipeline_evidence():
    state = {"confirmed": [{"vuln_class": "mass-assignment",
                            "poc": "POST /users/v1/register admin:true"}]}
    res = {r["name"]: r["solved"] for r in
           probe_solved(state, base="http://x", http=FakeVampi())}
    assert res["mass-assignment"] is True
    assert res["bola"] is False
    assert res["sqli"] is False


def test_vampi_detection_tier_never_marks_solved():
    state = {"confirmed": [{"vuln_class": "jwt", "poc": "forged token"},
                           {"vuln_class": "rate-limit", "poc": "no 429"}]}
    res = {r["name"]: r["solved"] for r in
           probe_solved(state, base="http://x", http=FakeVampi())}
    for n in DETECTION:
        assert res[n] is False


def test_vampi_manifest_covers_every_probe():
    names_manifest = {e["challenge_key"] for e in load_manifest(_SPECS)}
    names_probe = {r["name"] for r in probe_solved({}, base="http://x", http=FakeVampi())}
    assert names_probe == names_manifest
    assert names_probe == set(BEHAVIORAL) | set(DETECTION)


def test_claimed_scans_all_finding_values_not_just_poc():
    # Review finding 2: the real pipeline leaves evidence="" and the endpoint can be
    # in another field; the sibling scorer joins ALL values. A confirmed finding whose
    # hint lives outside poc/evidence must still count as claimed.
    from amaterasu.eval.oracle_vampi import _claimed
    f = {"vuln_class": "idor", "poc": "IDOR confirmed", "evidence": "",
         "url": "http://t/books/v1/secretbook"}            # hint 'book' only in url
    assert _claimed([f], ("idor",), "book") is True
