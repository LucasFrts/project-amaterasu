from amaterasu.agent import tool_playbook as tp


def _fp(server=None, js=None):
    return {"server": server or {"webserver": "", "tech": [], "versions": {}},
            "client": {"frameworks": []}, "js": js or {"endpoints": []}}


def test_target_type_api_from_endpoints():
    assert tp.target_type(_fp(js={"endpoints": ["/api/v1/users", "/health"]})) == "api"
    assert tp.target_type(_fp(js={"endpoints": ["/graphql"]})) == "api"


def test_target_type_defaults_web():
    assert tp.target_type(_fp(js={"endpoints": ["/about", "/login"]})) == "web"
    assert tp.target_type({}) == "web"


def test_detect_profile_waf_forces_stealth():
    assert tp.detect_profile(_fp(server={"webserver": "cloudflare", "tech": [], "versions": {}})) == "stealth"
    assert tp.detect_profile(_fp(server={"webserver": "nginx", "tech": ["sucuri"], "versions": {}})) == "stealth"


def test_detect_profile_normal_when_no_waf():
    assert tp.detect_profile(_fp(server={"webserver": "nginx", "tech": ["php"], "versions": {}})) == "normal"


def test_optimize_params_php_gobuster_extensions():
    args = tp.optimize_params("gobuster", _fp(server={"webserver": "apache", "tech": ["php"], "versions": {}}), "normal")
    assert "php,php3,php4,php5,phtml,html" in args


def test_optimize_params_waf_forces_stealth_even_if_normal_requested():
    fp = _fp(server={"webserver": "cloudflare", "tech": [], "versions": {}})
    args = tp.optimize_params("sqlmap", fp, "normal")  # WAF -> stealth regardless
    assert "1" in args  # stealth level/risk/threads=1
    assert "risk=3" not in args and "risk=2" not in args


def test_optimize_params_unknown_tool_empty():
    assert tp.optimize_params("definitely-not-a-tool", _fp(), "normal") == []


def test_no_banned_dos_flags_anywhere():
    blob = repr(tp.PARAM_PROFILES) + repr(tp.TECH_PARAM_OVERRIDES)
    for banned in tp._BANNED_FLAGS:
        assert banned not in blob, f"DoS-class flag {banned!r} leaked into a profile"


def test_only_stealth_and_normal_profiles():
    for tool, profiles in tp.PARAM_PROFILES.items():
        assert set(profiles) == {"stealth", "normal"}, tool
