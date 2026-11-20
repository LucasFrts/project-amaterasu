"""Injectable DOM-render oracle seam — confirms on a REAL execution side-effect
observed via the browser JS context, NEVER on marker reflection in DOM text."""
from amaterasu.agent.xss_dom_oracle import dom_marker_executed

_PROBE = {"global": "__amat_xss_zz__", "expect": "tok"}


def test_marker_executes_when_global_set():
    # The injected handler ran and set the window global -> executed.
    fn = lambda url, probe: {"global_set": True, "console_seen": False,
                             "dialog_fired": False}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is True


def test_marker_executes_when_console_nonce_seen():
    fn = lambda url, probe: {"global_set": False, "console_seen": True,
                             "dialog_fired": False}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is True


def test_marker_executes_when_dialog_fired():
    fn = lambda url, probe: {"global_set": False, "console_seen": False,
                             "dialog_fired": True}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is True


def test_reflected_but_not_executed_is_false():
    # THE FP GUARD: the backend reports the marker was present in the DOM text
    # (reflection) but NO execution side-effect fired -> NOT executed. Reflection
    # is never a confirmation; the oracle does not even inspect DOM text.
    fn = lambda url, probe: {"global_set": False, "console_seen": False,
                             "dialog_fired": False,
                             "dom_present": True,
                             "dom_html": "<img src=x onerror=alert(1)> reflected"}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is False


def test_no_side_effect_is_false():
    fn = lambda url, probe: {"global_set": False, "console_seen": False,
                             "dialog_fired": False}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is False


def test_no_backend_is_none_never_true():
    assert dom_marker_executed("http://x/?q=p", _PROBE,
                               dom_oracle_fn=lambda u, p: None) is None


def test_default_fn_is_none():
    # No backend injected -> unknown, never a false confirm.
    assert dom_marker_executed("http://x/?q=p", _PROBE) is None


def test_non_dict_snapshot_is_none():
    assert dom_marker_executed("http://x/?q=p", _PROBE,
                               dom_oracle_fn=lambda u, p: "nope") is None
