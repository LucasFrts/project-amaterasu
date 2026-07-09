from amaterasu.agent import copilot_control as ctl


def test_absent_defaults_to_operator(tmp_path):
    assert ctl.read_control(tmp_path)["holder"] == "operator"
    assert ctl.agent_holds(tmp_path) is False


def test_grant_and_revoke_roundtrip(tmp_path):
    ctl.set_holder(tmp_path, "agent", now_fn=lambda: "T1")
    assert ctl.agent_holds(tmp_path) is True
    assert ctl.read_control(tmp_path)["ts"] == "T1"
    ctl.set_holder(tmp_path, "operator", now_fn=lambda: "T2")
    assert ctl.agent_holds(tmp_path) is False


def test_valid_but_non_dict_json_fails_safe(tmp_path):
    """FIX 4: json.loads on a non-dict JSON value (list/null/str/number) must not
    crash the drive loop with AttributeError on .get('holder') — fail-safe to
    operator, same as absent/corrupt."""
    p = tmp_path / "copilot-control.json"
    p.write_text("[]", encoding="utf-8")
    assert ctl.read_control(tmp_path)["holder"] == "operator"
    assert ctl.agent_holds(tmp_path) is False


def test_bad_holder_rejected(tmp_path):
    try:
        ctl.set_holder(tmp_path, "somebody")
        assert False, "expected ValueError"
    except ValueError:
        pass
