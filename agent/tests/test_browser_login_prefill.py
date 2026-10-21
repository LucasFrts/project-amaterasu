from amaterasu.agent import browser as B


def test_detect_login_fields_js_reports_input_types():
    js = B.detect_login_fields_js()
    assert "querySelectorAll('input')" in js and "el.type" in js


def test_pick_login_fields_finds_nearest_preceding_text_input():
    inputs = [
        {"type": "text", "selector": "#search", "index": 0},
        {"type": "email", "selector": "#user", "index": 1},
        {"type": "password", "selector": "#pass", "index": 2},
    ]
    sels = B.pick_login_fields(inputs)
    assert sels == {"user_selector": "#user", "pass_selector": "#pass"}


def test_pick_login_fields_no_password_returns_empty():
    inputs = [{"type": "text", "selector": "#q", "index": 0}]
    assert B.pick_login_fields(inputs) == {"user_selector": "", "pass_selector": ""}


def test_pick_login_fields_explicit_overrides_win():
    inputs = [
        {"type": "text", "selector": "#wrong", "index": 0},
        {"type": "password", "selector": "#pass", "index": 1},
    ]
    sels = B.pick_login_fields(inputs, user_selector="#override", pass_selector="#pass2")
    assert sels == {"user_selector": "#override", "pass_selector": "#pass2"}


def test_build_fill_js_sets_both_fields_and_dispatches_input_event():
    js = B.build_fill_js("#user", "#pass", "alice", "s3cret")
    assert "#user" in js and "#pass" in js and "alice" in js and "s3cret" in js
    assert "dispatchEvent" in js


def test_build_fill_js_escapes_quotes_in_values():
    js = B.build_fill_js("#user", "#pass", 'a"b', "x</script>")
    assert 'a"b' not in js  # must be JSON-escaped, not spliced raw
    assert "\\\"b" in js
