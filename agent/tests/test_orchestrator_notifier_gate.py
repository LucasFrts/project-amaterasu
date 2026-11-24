"""The desktop-notifier gate (`orchestrator._select_notifier`).

Loopback --target-base means a test environment (the eval on 127.0.0.1:PORT, a
local app on localhost) whose run must NOT fire `notify-send` on the operator's
desktop. A --mock run is silent too. A real external target still gets the live
LinuxNotifier. Detection is generic (the shared loopback helper, no
target-specific strings)."""
from amaterasu.agent import notify as N
from amaterasu.agent.orchestrator import _select_notifier


def test_mock_run_is_null_notifier():
    assert isinstance(_select_notifier(True, None), N.NullNotifier)
    # mock wins even against a real target.
    assert isinstance(_select_notifier(True, "https://example.com"), N.NullNotifier)


def test_loopback_target_base_is_null_notifier():
    for base in (
        "http://127.0.0.1:3005",   # eval / Juice Shop
        "http://localhost:3000",
        "http://[::1]:8080",
        "https://sub.localhost",
        "http://127.0.0.1",
    ):
        assert isinstance(_select_notifier(False, base), N.NullNotifier), base


def test_real_external_target_is_linux_notifier():
    assert isinstance(_select_notifier(False, "https://example.com"), N.LinuxNotifier)
    assert isinstance(_select_notifier(False, "https://app.target.com:8443"), N.LinuxNotifier)


def test_none_target_base_is_null_safe_real_notifier():
    # No --target-base given: not loopback, so a (presumed real) run still alerts.
    assert isinstance(_select_notifier(False, None), N.LinuxNotifier)
