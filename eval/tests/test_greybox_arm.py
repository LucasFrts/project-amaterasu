"""Task 6 — the eval's source_read provenance invariant. The black-box arm must
prove no source byte was read (honest baseline); the grey-box arm must prove the
source WAS read and report a source-lead count. The guarantee rests on this
run-recorded provenance, not on a filesystem-containment check (both arms share
the same workdir/scope paths)."""
from __future__ import annotations

import pytest

from amaterasu.eval.run_eval import assert_source_provenance, source_lead_count


def _ev(source_read):
    return [{"type": "subsystem",
             "detail": {"name": "source_provenance", "source_read": source_read}}]


def test_blackbox_arm_asserts_no_source_read():
    # black-box arm expects read == False; a run that read source fails loud
    with pytest.raises(Exception):
        assert_source_provenance(_ev(True), expect_read=False)
    assert_source_provenance(_ev(False), expect_read=False)   # clean baseline: ok


def test_greybox_arm_requires_source_read():
    with pytest.raises(Exception):
        assert_source_provenance(_ev(False), expect_read=True)
    assert_source_provenance(_ev(True), expect_read=True)       # ok


def test_missing_provenance_treated_as_no_read():
    assert_source_provenance([], expect_read=False)            # no event == no read
    with pytest.raises(Exception):
        assert_source_provenance([], expect_read=True)         # expected a read, none


def test_source_lead_count():
    state = {"subdomains": [{"host": "localhost"}]}
    sub = {"surface": [{"source": "source_miner", "vuln_class": "ssrf"},
                       {"source": "js_api_miner", "vuln_class": "xss"},
                       {"source": "source_miner", "vuln_class": "rce"}]}
    assert source_lead_count({"localhost": sub}) == 2
