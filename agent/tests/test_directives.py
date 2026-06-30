from amaterasu.agent import directives


def test_append_and_pending_and_consume(tmp_path):
    rec = directives.append_directive(tmp_path, {"seed_host": "api.x", "vuln_class": "ssti", "hint": "try {{7*7}}"})
    assert rec["id"] == "d0" and rec["status"] == "pending" and rec["ts"]
    assert [d["id"] for d in directives.pending(tmp_path)] == ["d0"]
    directives.mark_consumed(tmp_path, "d0")
    assert directives.pending(tmp_path) == []


def test_ids_are_monotonic(tmp_path):
    directives.append_directive(tmp_path, {"seed_host": "a.x"})
    rec = directives.append_directive(tmp_path, {"seed_host": "b.x"})
    assert rec["id"] == "d1"


def test_seed_host_required(tmp_path):
    import pytest
    with pytest.raises(ValueError):
        directives.append_directive(tmp_path, {"hint": "no host"})
