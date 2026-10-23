from amaterasu.agent import notify as N


def test_should_desktop_notify_critical_human_needed():
    assert N.should_desktop_notify("human_needed", {"severity": "critical"}) is True


def test_should_desktop_notify_non_critical_human_needed_is_false():
    assert N.should_desktop_notify("human_needed", {"severity": "info"}) is False
    assert N.should_desktop_notify("human_needed", {}) is False


def test_should_desktop_notify_confirmed_finding_is_true():
    assert N.should_desktop_notify("finding", {"vuln_class": "sqli", "confirmed": True}) is True


def test_should_desktop_notify_unconfirmed_candidate_is_false():
    assert N.should_desktop_notify("finding", {"vuln_class": "sqli", "confirmed": False}) is False
    # A finding that does not say it is confirmed is not treated as confirmed.
    assert N.should_desktop_notify("finding", {"vuln_class": "sqli"}) is False


def test_should_desktop_notify_other_types_false():
    assert N.should_desktop_notify("phase_change", {}) is False
    assert N.should_desktop_notify("tool_run", {}) is False


def test_format_alert_human_needed():
    title, body = N.format_alert("human_needed", "host.example.com",
                                  {"reason": "token_dead", "action": "run X"})
    assert "human" in title.lower()
    assert "host.example.com" in body and "token_dead" in body and "run X" in body


def test_format_alert_finding():
    title, body = N.format_alert("finding", "host.example.com",
                                  {"vuln_class": "sqli", "severity": "critical"})
    assert "finding" in title.lower()
    assert "sqli" in body


def test_format_alert_unknown_type_does_not_crash():
    title, body = N.format_alert("phase_change", None, {})
    assert isinstance(title, str) and isinstance(body, str)


def test_linux_notifier_calls_runner_fn_with_notify_send():
    calls = []
    notifier = N.LinuxNotifier(runner_fn=calls.append)
    notifier.send("T", "B", urgency="critical")
    assert calls[0][0] == "notify-send"
    assert "T" in calls[0] and "B" in calls[0]


def test_linux_notifier_swallows_runner_errors():
    def boom(argv):
        raise OSError("no notify-send")
    N.LinuxNotifier(runner_fn=boom).send("T", "B", urgency="normal")  # must not raise


def test_null_notifier_is_noop():
    N.NullNotifier().send("T", "B", urgency="critical")  # must not raise
