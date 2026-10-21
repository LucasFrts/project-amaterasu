"""FIX D: React-safe fill = focus + CDP Input.insertText (never el.value = ...)."""
from amaterasu.agent import browser as B
from amaterasu.agent import credentials, login_config


def test_cdp_focus_and_clear_js_targets_selector_and_escapes():
    js = B._cdp_focus_and_clear_js('input[name="a\\"b"]')
    assert ".focus()" in js
    assert "querySelector(" in js
    assert '\\"b' in js                           # JSON-escaped, not spliced raw
    assert ".value =" not in js and ".value=" not in js   # React-unsafe write absent


def test_cdppage_insert_text_sends_input_insert_text_method(monkeypatch):
    sent = []
    monkeypatch.setattr(B._CDPPage, "_ensure", lambda self: None)
    page = B._CDPPage(9333)
    monkeypatch.setattr(page, "_send", lambda method, params: sent.append((method, params)))
    page.insert_text("hello")
    assert sent == [("Input.insertText", {"text": "hello"})]


def test_prefill_uses_insert_text_not_value_assignment(monkeypatch):
    evals = []
    filled = []
    detect = B.detect_login_fields_js()
    fields = [{"type": "text", "selector": "#user", "index": 0},
              {"type": "password", "selector": "#pass", "index": 1}]

    def fake_eval(port, expr):
        evals.append(expr)
        if expr == detect:
            return fields
        return None

    cfg = login_config.normalize({"login_url": "https://t.com/", "credential_label": "alice"})
    monkeypatch.setattr(login_config, "load", lambda d: cfg)
    monkeypatch.setattr(credentials, "load", lambda d: [])
    monkeypatch.setattr(credentials, "pick", lambda creds, label: {
        "username": "alice", "password": "s3cret", "label": "alice"})
    monkeypatch.setattr(B, "cdp_navigate", lambda port, url, **kw: None)
    monkeypatch.setattr(B, "cdp_eval", fake_eval)
    monkeypatch.setattr(B, "cdp_focus_and_insert_text",
                        lambda port, sel, text: filled.append((port, sel, text)))

    B._prefill_login(9333, None, explicit=False)

    assert filled == [(9333, "#user", "alice"), (9333, "#pass", "s3cret")]
    assert not any(e == B.build_fill_js("#user", "#pass", "alice", "s3cret") for e in evals)
    assert not any("el.value" in e for e in evals)
