"""B6: the scope-file pattern guard must keep a bare `localhost` line (loopback)
so the eval harness can scope a single local target, while still rejecting policy
prose / bare non-loopback labels (the junk-host guard that protects the state dir)."""
from amaterasu.agent.orchestrator import _is_scope_pattern, _scope_lines


def test_scope_pattern_accepts_localhost_loopback():
    assert _is_scope_pattern("localhost") is True
    assert _is_scope_pattern("*.localhost") is True


def test_scope_pattern_still_rejects_prose_and_bare_label():
    assert _is_scope_pattern("this is policy prose") is False
    assert _is_scope_pattern("randomword") is False
    assert _is_scope_pattern("app.example.com") is True


def test_scope_lines_keeps_localhost(tmp_path):
    f = tmp_path / "scope"
    f.write_text("localhost\n# comment\n", encoding="utf-8")
    assert _scope_lines(f) == ["localhost"]
