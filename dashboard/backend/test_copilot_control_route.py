from amaterasu.dashboard.backend import reader


def test_read_control_absent_is_operator(tmp_path):
    assert reader.read_copilot_control(tmp_path, "h.test")["holder"] == "operator"


def test_read_control_reflects_set(tmp_path):
    from amaterasu.agent import copilot_control as ctl
    apex_dir = tmp_path / "h.test"
    apex_dir.mkdir()
    ctl.set_holder(apex_dir, "agent", now_fn=lambda: "T")
    assert reader.read_copilot_control(tmp_path, "h.test")["holder"] == "agent"
