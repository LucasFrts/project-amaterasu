"""Task 7 — injectable DOM-render oracle seam."""
from amaterasu.agent.xss_dom_oracle import dom_marker_executed


def test_marker_executes_when_dialog_fired():
    fn = lambda url, marker: {"dialog_fired": True, "dom_html": ""}
    assert dom_marker_executed("http://x/?q=p", "ZZ", dom_oracle_fn=fn) is True


def test_marker_present_unescaped_is_true():
    fn = lambda url, marker: {"dialog_fired": False,
                              "dom_html": "<img src=x onerror=alert('ZZ')>"}
    assert dom_marker_executed("http://x/?q=p", "ZZ", dom_oracle_fn=fn) is True


def test_marker_escaped_is_false():
    fn = lambda url, marker: {"dialog_fired": False,
                              "dom_html": "&lt;img src=x onerror=alert('ZZ')&gt;"}
    assert dom_marker_executed("http://x/?q=p", "ZZ", dom_oracle_fn=fn) is False


def test_no_backend_is_none_never_true():
    assert dom_marker_executed("http://x/?q=p", "ZZ", dom_oracle_fn=lambda u, m: None) is None


def test_default_fn_is_none():
    # No backend injected -> unknown, never a false confirm.
    assert dom_marker_executed("http://x/?q=p", "ZZ") is None


def test_inert_text_marker_is_false():
    # Marker injected as inert TEXT inside an element (not a live tag) must NOT
    # read as executed, even if the snapshot contains a stray '<'.
    fn = lambda url, marker: {"dialog_fired": False,
                              "dom_html": '<div class="comment">hello ZZ</div>'}
    assert dom_marker_executed("http://x/?q=p", "ZZ", dom_oracle_fn=fn) is False
