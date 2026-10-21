from amaterasu.agent import live_marker as LM


def test_derive_marker_js_looks_for_logout_signal():
    js = LM.derive_marker_js()
    assert "log" in js.lower()  # logout/log out text scan


def test_pick_live_marker_override_wins_even_with_candidates():
    assert LM.pick_live_marker(["Log out"], override="MyAccount#42") == "MyAccount#42"


def test_pick_live_marker_first_nonempty_candidate():
    assert LM.pick_live_marker(["", "Sign out", "Log out"]) == "Sign out"


def test_pick_live_marker_no_candidates_no_override_returns_empty():
    # empty string => session.py's existing hardcoded-"login" fallback applies
    assert LM.pick_live_marker([]) == ""
