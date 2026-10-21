"""FIX B/C: deterministic i18n login opener (click trigger -> settle -> re-detect),
opener_selector honored first, visible-only, sign-up excluded."""
import re

from amaterasu.agent import browser as B
from amaterasu.agent import credentials, login_config

PASSWORD_FIELDS = [{"type": "text", "selector": "#user", "index": 0},
                   {"type": "password", "selector": "#pass", "index": 1}]


def _harness(monkeypatch, responses, *, opener_selector=""):
    """Stub the CDP seams. `responses` maps 'detect' | 'selector' | 'pattern' to a
    list of scripted return values, consumed in call order. Records every call."""
    calls = []
    queues = {k: list(v) for k, v in responses.items()}
    cfg = login_config.normalize({"login_url": "https://t.com/", "credential_label": "alice",
                                  "opener_selector": opener_selector})

    def fake_eval(port, expr):
        if expr == B.detect_login_fields_js():
            kind = "detect"
        elif opener_selector and expr == B._selector_opener_js(opener_selector):
            kind = "selector"
        elif expr == B.find_login_opener_js():
            kind = "pattern"
        else:
            kind = "other"
        calls.append((kind, expr))
        return queues[kind].pop(0)

    monkeypatch.setattr(login_config, "load", lambda d: cfg)
    monkeypatch.setattr(credentials, "load", lambda d: [])
    monkeypatch.setattr(credentials, "pick", lambda creds, label: {
        "username": "alice", "password": "s3cret", "label": "alice"})
    monkeypatch.setattr(B, "cdp_navigate", lambda port, url, **kw: calls.append(("navigate", url)))
    monkeypatch.setattr(B, "cdp_eval", fake_eval)
    monkeypatch.setattr(B, "_PREFILL_OPENER_SETTLE_S", 0)
    filled = []
    monkeypatch.setattr(B, "cdp_focus_and_insert_text",
                        lambda port, sel, text: filled.append((sel, text)) or True)
    return calls, filled


# ── FIX B: opener JS + prefill ordering ─────────────────────────────────────────

def test_find_login_opener_js_contains_pattern_source_and_click():
    js = B.find_login_opener_js()
    assert "log ?in" in js                       # a LOGIN_TRIGGER_PATTERNS source
    assert "click()" in js
    assert "offsetParent === null" in js         # visible-only
    assert "criar conta" in js                   # sign-up exclusion is wired in too


def test_prefill_tries_opener_selector_first(monkeypatch):
    calls, filled = _harness(monkeypatch, {
        "selector": [True],
        "detect": [PASSWORD_FIELDS],
        "pattern": [],
    }, opener_selector="#login-btn")
    B._prefill_login(9333, None, explicit=False)
    kinds = [k for k, _ in calls]
    assert kinds[:3] == ["navigate", "selector", "detect"]
    assert calls[1][1] == B._selector_opener_js("#login-btn")
    assert "#login-btn" in calls[1][1]
    assert "pattern" not in kinds                # no pattern click once selector clicked
    assert filled == [("#user", "alice"), ("#pass", "s3cret")]


def test_prefill_falls_back_to_pattern_opener_when_no_opener_selector(monkeypatch):
    calls, filled = _harness(monkeypatch, {
        "detect": [[], PASSWORD_FIELDS],
        "pattern": [True],
    })
    B._prefill_login(9333, None, explicit=False)
    assert [k for k, _ in calls] == ["navigate", "detect", "pattern", "detect"]
    assert calls[2][1] == B.find_login_opener_js()
    assert filled, "fill should run after the re-detect"


def test_prefill_skips_cleanly_when_still_no_password_field_after_opener(monkeypatch, capsys):
    calls, filled = _harness(monkeypatch, {
        "detect": [[], []],
        "pattern": [True],
    })
    B._prefill_login(9333, None, explicit=False)   # must not raise
    assert "could not find username/password fields" in capsys.readouterr().out
    assert filled == []
    assert [k for k, _ in calls] == ["navigate", "detect", "pattern", "detect"]


def test_prefill_skips_opener_step_when_password_already_present(monkeypatch):
    calls, filled = _harness(monkeypatch, {
        "detect": [PASSWORD_FIELDS],
        "pattern": [],
    })
    B._prefill_login(9333, None, explicit=False)
    assert "pattern" not in [k for k, _ in calls]  # no spurious click on a visible form
    assert filled == [("#user", "alice"), ("#pass", "s3cret")]


# ── FIX C: trigger / exclusion pattern lists (Python re cross-check of JS source) ─

def _matches_any(patterns, text):
    return any(re.search(p, text, re.I) for p in patterns)


def test_login_trigger_patterns_cover_known_locales():
    for text in ["Log In", "Login", "Sign in", "Entrar", "Fazer login",
                 "Iniciar sesión", "Connexion", "Anmelden", "Accedi", "Inloggen"]:
        assert _matches_any(B.LOGIN_TRIGGER_PATTERNS, text), text


def test_signup_exclude_patterns_catch_criar_conta_and_sign_up():
    for text in ["Criar conta", "Sign up", "Register", "Registrieren"]:
        assert _matches_any(B.SIGNUP_EXCLUDE_PATTERNS, text), text


def test_login_pattern_does_not_match_signup_text():
    for text in ["Sign up", "Criar conta", "Register"]:
        assert not _matches_any(B.LOGIN_TRIGGER_PATTERNS, text), text


def test_has_password_field_ignores_hidden_password():
    # A display:none / pre-rendered modal password must NOT count as "form visible",
    # so the opener still runs. (Fast-follow to the opus SHOULD-FIX.)
    hidden = [{"type": "password", "selector": "#p", "index": 0, "visible": False}]
    visible = [{"type": "password", "selector": "#p", "index": 0, "visible": True}]
    no_flag = [{"type": "password", "selector": "#p", "index": 0}]  # back-compat
    assert B._has_password_field(hidden) is False
    assert B._has_password_field(visible) is True
    assert B._has_password_field(no_flag) is True   # absent flag defaults visible


def test_detect_login_fields_js_reports_visibility():
    js = B.detect_login_fields_js()
    assert "offsetParent" in js and "visible" in js
