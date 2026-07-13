from amaterasu.arsenal.runner import _doctor_lines, doctor_check_cmd, tool_binary


def test_tool_binary_when_name_equals_binary():
    assert tool_binary({"name": "nuclei", "invoke": "nuclei -u {target}"}) == "nuclei"


def test_tool_binary_when_name_differs_from_binary():
    # httpx-fp runs the httpx binary — doctor must check 'httpx', not 'httpx-fp'
    assert tool_binary({"name": "httpx-fp", "invoke": "httpx -u {target} -json"}) == "httpx"


def test_tool_binary_for_cbb_script_is_interpreter():
    assert tool_binary({"name": "sspp-probe",
                        "invoke": "python3 /workspace/x/sspp_probe.py {target}"}) == "python3"


# I3: doctor_check_cmd tests
def test_doctor_check_cmd_interpreter_prefixed_uses_test_e():
    # xsstrike is invoked via python3 with an absolute script path
    result = doctor_check_cmd({
        "name": "xsstrike",
        "invoke": "python3 /opt/XSStrike/xsstrike.py -u {target}",
    })
    assert result == ["test", "-e", "/opt/XSStrike/xsstrike.py"]


def test_doctor_check_cmd_plain_binary_uses_which():
    result = doctor_check_cmd({"name": "httpx-fp", "invoke": "httpx -u {target} -json"})
    assert result == ["which", "httpx"]


def test_doctor_check_cmd_nuclei_uses_which():
    result = doctor_check_cmd({"name": "nuclei", "invoke": "nuclei -u {target}"})
    assert result == ["which", "nuclei"]


# doctor must surface the --egress direct scan container, not just the mode-off one.
def test_doctor_lines_reports_scan_container_down():
    lines = _doctor_lines(main_up=True, scan_up=False, missing=[], browser="agent-browser: present")
    text = "\n".join(lines)
    assert "amaterasu-arsenal-scan" in text
    assert "DOWN" in text
    # the plain container being UP must not mask the direct-tier gap
    assert any("amaterasu-arsenal-scan" in ln and "DOWN" in ln for ln in lines)


def test_doctor_lines_reports_scan_container_up():
    lines = _doctor_lines(main_up=True, scan_up=True, missing=[], browser="agent-browser: present")
    assert any("amaterasu-arsenal-scan" in ln and "UP" in ln for ln in lines)
