from amaterasu.agent import copilot_control as ctl


def test_operator_paused_false_when_no_file(tmp_path):
    assert ctl.operator_paused(tmp_path) is False


def test_operator_paused_true_when_operator_holds(tmp_path):
    ctl.set_holder(tmp_path, "operator")
    assert ctl.operator_paused(tmp_path) is True
    ctl.set_holder(tmp_path, "agent")
    assert ctl.operator_paused(tmp_path) is False


def test_pause_wait_returns_immediately_when_not_paused(tmp_path):
    sleeps = []
    emits = []
    ctl.pause_wait(
        tmp_path,
        sleep_fn=lambda s: sleeps.append(s),
        emit_fn=lambda t: emits.append(t),
    )
    assert sleeps == []
    assert emits == []


def test_pause_wait_blocks_then_resumes():
    states = iter([True, True, False])
    sleeps = []
    emits = []
    ctl.pause_wait(
        "/unused",
        sleep_fn=lambda s: sleeps.append(s),
        emit_fn=lambda t: emits.append(t),
        is_paused_fn=lambda: next(states),
    )
    assert len(sleeps) == 2
    assert emits == ["paused", "resumed"]
