from amaterasu.arsenal.runner import _is_loopback_target, run_tool


def test_is_loopback_target_true_for_localhost_and_127():
    assert _is_loopback_target("http://localhost:3000") is True
    assert _is_loopback_target("localhost") is True
    assert _is_loopback_target("http://127.0.0.1:3000/x") is True
    assert _is_loopback_target("http://sub.localhost/") is True


def test_is_loopback_target_false_for_external():
    assert _is_loopback_target("https://example.com") is False
    assert _is_loopback_target("http://8.8.8.8") is False
    assert _is_loopback_target(None) is False
    assert _is_loopback_target("") is False


def test_run_tool_still_refuses_external_egress_off():
    # A scope_required tool against an external target under --egress off must
    # STILL be refused (no allow_bare) — the loopback exemption must not leak.
    res = run_tool("httpx", "https://example.com", egress="off",
                   scope_check=lambda t, sf: True)
    assert res.ran is False
    assert "BARE real IP" in (res.stderr or "")


def test_run_tool_allows_loopback_egress_off():
    # Loopback target under --egress off must NOT be refused for the leak reason
    # (it may still no-op for other reasons, but not the bare-IP refusal).
    res = run_tool("httpx", "http://localhost:3000", egress="off",
                   scope_check=lambda t, sf: True)
    assert not (res.ran is False and "BARE real IP" in (res.stderr or ""))
