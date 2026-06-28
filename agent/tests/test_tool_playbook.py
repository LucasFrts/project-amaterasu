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


def _catalog(tmp_path, names):
    p = tmp_path / "tools.yaml"
    body = "tools:\n" + "".join(f"  - name: {n}\n    engine: kali\n" for n in names)
    p.write_text(body)
    return p


def test_recommend_filters_to_catalog(tmp_path):
    cat = _catalog(tmp_path, ["nuclei", "ffuf", "httpx"])  # no dalfox/sqlmap/gobuster
    recs = tp.recommend_tools(_fp(server={"webserver": "nginx", "tech": ["php"], "versions": {}}),
                               tools_path=cat)
    tools = {r["tool"] for r in recs}
    assert tools <= {"nuclei", "ffuf", "httpx"}
    assert "gobuster" not in tools and "sqlmap" not in tools
    assert recs == sorted(recs, key=lambda r: r["score"], reverse=True)  # ranked


def test_recommend_vuln_class_bias(tmp_path):
    cat = _catalog(tmp_path, ["nuclei", "sqlmap", "ffuf"])
    recs = tp.recommend_tools(_fp(), vuln_class="sqli", tools_path=cat)
    assert recs[0]["tool"] == "sqlmap"  # biased to the front for sqli


def test_recommend_missing_catalog_empty():
    assert tp.recommend_tools(_fp(), tools_path="/no/such/tools.yaml") == []


def test_recommend_empty_fp_empty(tmp_path):
    cat = _catalog(tmp_path, ["nuclei"])
    assert tp.recommend_tools({}, tools_path=cat) == []


def test_format_playbook_one_line_per_rec():
    recs = [{"tool": "nuclei", "score": 0.95, "profile": "normal", "params": ["-severity", "critical,high"]},
            {"tool": "ffuf", "score": 0.9, "profile": "stealth", "params": ["-t", "10"]}]
    out = tp.format_playbook(recs)
    lines = out.splitlines()
    assert len(lines) == 2
    assert "nuclei" in lines[0] and "normal" in lines[0] and "-severity" in lines[0]
    assert tp.format_playbook([]) == ""


def test_load_catalog_null_tools_returns_empty(tmp_path):
    """_load_catalog must not raise when 'tools:' is null (YAML null value)."""
    p = tmp_path / "tools.yaml"
    p.write_text("tools:\n")   # null tools key — same as tools: null
    result = tp._load_catalog(str(p))
    assert result == frozenset(), f"expected empty frozenset, got {result!r}"


def test_every_table_tool_ships_or_known_absent():
    """Drift guard: each table tool is in tools.yaml or explicitly _KNOWN_ABSENT."""
    catalog = tp._load_catalog(str(tp.TOOLS_YAML))
    if not catalog:
        return  # real catalog absent in this env — guard is a no-op (fail-soft)
    named = set()
    for m in tp.TOOL_EFFECTIVENESS.values():
        named |= set(m)
    named |= {t for ts in tp.VULN_CLASS_TOOLS.values() for t in ts}
    drift = named - catalog - tp._KNOWN_ABSENT
    assert not drift, f"table tools neither shipped nor _KNOWN_ABSENT: {drift}"
