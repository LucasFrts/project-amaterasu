from amaterasu.agent import impact_validation as iv


def test_impact_check_none_without_send_fn_style_inputs():
    # Mirrors the --mock / no-egress path: identities present but transport unusable.
    # A send_fn that raises must be swallowed -> None (fail-safe), never a crash.
    def boom(*a, **k):
        raise RuntimeError("no egress in mock")
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/x"},
        theory=None, identities=[{"name": "a"}],
        scope_gate=type("G", (), {"allows": lambda self, u: True})(),
        send_fn=boom)
    assert r is None


def test_impact_check_none_when_scope_gate_denies_everything():
    # Fail-closed scope gate -> replay refuses own -> no baseline -> ran with [] verdicts,
    # but NEVER a promote signal on its own.
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://evil.example/x"},
        theory=None, identities=[{"name": "a", "cookies": {"s": "1"}}],
        scope_gate=type("G", (), {"allows": lambda self, u: False})(),
        send_fn=lambda *a, **k: {"status": 200, "body": "x"})
    assert r["ran"] is True
    assert r["verdicts"] == []
    assert r["refused"] == "out-of-scope"
