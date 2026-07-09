"""Scope parser must ignore non-host-pattern lines (policy prose). A program.txt
that is raw H1 policy text (sentences with spaces) must NOT seed junk hosts — that
previously crashed recon with 'File name too long' when a sentence became a host
dir name.
"""
from amaterasu.agent.orchestrator import _read_scope, _read_out_scope

PROSE_AND_HOSTS = """\
# stripchat scope
Each severity lists the 90-day average bounty and the percentage of total resolved reports.
Avg. bounty $200
44.90% submissions
by participating in this program, you agree to act in good faith and avoid service disruption.

*.stripchat.com
stripchat.com
go.stripchat.com
!pxl.stripchat.com
!support.stripchat.com
"""


def _write(tmp_path, text):
    (tmp_path / "program.txt").write_text(text, encoding="utf-8")
    return tmp_path


def test_read_scope_keeps_only_host_patterns(tmp_path):
    d = _write(tmp_path, PROSE_AND_HOSTS)
    assert _read_scope(d) == ["*.stripchat.com", "stripchat.com", "go.stripchat.com"]


def test_read_out_scope_keeps_only_host_deny_patterns(tmp_path):
    d = _write(tmp_path, PROSE_AND_HOSTS)
    assert _read_out_scope(d) == ["pxl.stripchat.com", "support.stripchat.com"]


def test_prose_only_file_yields_empty_scope(tmp_path):
    d = _write(tmp_path, "This is a policy paragraph with no hosts at all.\nAvg. bounty $500\n")
    assert _read_scope(d) == []
    assert _read_out_scope(d) == []


def test_line_with_spaces_never_becomes_a_host(tmp_path):
    d = _write(tmp_path, "public disclosure of any vulnerability details is prohibited.\n")
    assert _read_scope(d) == []
