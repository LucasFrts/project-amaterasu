"""A 0-finding run where auth_hunt skipped for lack of a session must NOT read as
a clean/vuln-free result — the authenticated surface went untested. The skip now
sets apex.state['auth_untested'], surfaced in compute_status + a loud end-of-run
line, so a hardened-target run can't masquerade as 'clean' covering only anon."""
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.orchestrator import compute_status


def test_auth_untested_flag_surfaces_in_status(tmp_path):
    apex = Apex(tmp_path)
    assert compute_status(apex)["auth_untested"] is False   # default clean
    apex.state["auth_untested"] = True
    assert compute_status(apex)["auth_untested"] is True     # surfaced, not silent
