from amaterasu.arsenal.runner import tool_binary


def test_tool_binary_when_name_equals_binary():
    assert tool_binary({"name": "nuclei", "invoke": "nuclei -u {target}"}) == "nuclei"


def test_tool_binary_when_name_differs_from_binary():
    # httpx-fp runs the httpx binary — doctor must check 'httpx', not 'httpx-fp'
    assert tool_binary({"name": "httpx-fp", "invoke": "httpx -u {target} -json"}) == "httpx"


def test_tool_binary_for_cbb_script_is_interpreter():
    assert tool_binary({"name": "sspp-probe",
                        "invoke": "python3 /workspace/x/sspp_probe.py {target}"}) == "python3"
