from amaterasu.arsenal.registry import validate_registry, index_by_name, SAFETY

GOOD = {
    "name": "nuclei", "category": "vuln-scan", "engine": "kali",
    "invoke": "nuclei -u {target} -silent", "target_arg": "target",
    "scope_required": True, "safety": "passive", "output": "lines",
    "when_to_use": "after recon to flag known CVEs",
    "what_for": "known-vuln signature detection",
    "avoid_when": "not for novel/logic bugs",
}


def test_valid_tool_passes():
    assert validate_registry([GOOD]) == []


def test_safety_enum_enforced():
    bad = dict(GOOD, safety="dangerous")
    assert any("safety" in e for e in validate_registry([bad]))
    assert SAFETY == {"passive", "active", "exploit"}


def test_missing_usage_context_fails():
    for field in ("when_to_use", "what_for", "avoid_when"):
        bad = dict(GOOD)
        bad[field] = ""
        errs = validate_registry([bad])
        assert any(field in e for e in errs), f"{field} not enforced"


def test_target_arg_requires_placeholder():
    bad = dict(GOOD, invoke="nuclei -silent")     # target_arg set but no {target}
    assert any("{target}" in e for e in validate_registry([bad]))


def test_index_by_name():
    idx = index_by_name([GOOD])
    assert idx["nuclei"]["category"] == "vuln-scan"


def test_httpx_fp_registered_and_registry_valid():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    assert "httpx-fp" in index_by_name(tools)
    fp = index_by_name(tools)["httpx-fp"]
    assert "-json" in fp["invoke"] and "{target}" in fp["invoke"]
    assert validate_registry(tools) == []        # whole registry still valid


def test_leaklens_registered_and_egress_safe():
    from amaterasu.arsenal.registry import load_registry, index_by_name, validate_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "leaklens" in idx, "leaklens not registered in tools.yaml"
    t = idx["leaklens"]
    # secrets scanner over a live crawl
    assert t["category"] == "js"
    assert t["safety"] == "passive"
    assert t["output"] == "json"
    assert t["engine"] == "kali"
    assert "{target}" in t["invoke"]
    # egress safety: Go binary -> proxychains can't catch it; must route via env
    assert t.get("raw_syn") is False
    assert t.get("ignores_proxy_env") is False
    # must NOT send out-of-scope / third-party / secret-exfil traffic by default
    inv = t["invoke"]
    assert "--validate" not in inv
    assert "--js-intel-npm-check" not in inv
    assert "--crawl-headless" not in inv
    assert "--no-update-check" in inv          # no outbound GitHub version ping
    # whole registry still valid after the addition
    assert validate_registry(tools) == []


def test_assetfinder_and_findomain_registered():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "assetfinder" in idx
    assert "{target}" in idx["assetfinder"]["invoke"]
    assert idx["assetfinder"]["safety"] == "passive"
    assert "findomain" in idx
    assert "{target}" in idx["findomain"]["invoke"]
    assert idx["findomain"]["safety"] == "passive"
    assert validate_registry(tools) == []


def test_shuffledns_registered_as_active():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "shuffledns" in idx
    assert "{target}" in idx["shuffledns"]["invoke"]
    assert idx["shuffledns"]["safety"] == "active"
    assert validate_registry(tools) == []


def test_waybackurls_registered():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "waybackurls" in idx
    assert "{target}" in idx["waybackurls"]["invoke"]
    assert idx["waybackurls"]["category"] == "crawl"
    assert idx["waybackurls"]["safety"] == "passive"
    assert validate_registry(tools) == []


def test_gobuster_and_dirsearch_registered():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "gobuster" in idx
    assert "{target}" in idx["gobuster"]["invoke"]
    assert idx["gobuster"]["safety"] == "active"
    assert "dirsearch" in idx
    assert "{target}" in idx["dirsearch"]["invoke"]
    assert idx["dirsearch"]["safety"] == "active"
    assert validate_registry(tools) == []


def test_gowitness_registered():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "gowitness" in idx
    assert "{target}" in idx["gowitness"]["invoke"]
    assert idx["gowitness"]["safety"] == "passive"
    assert validate_registry(tools) == []


def test_arjun_invoke_requests_structured_json_output():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "-oJ" in idx["arjun"]["invoke"]
    assert "/dev/stdout" in idx["arjun"]["invoke"]
    assert validate_registry(tools) == []


def test_msf_search_registered_read_only():
    from amaterasu.arsenal.registry import load_registry, index_by_name, validate_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "msf-search" in idx
    t = idx["msf-search"]
    assert t["safety"] == "passive"
    assert t["requires_confirmation"] is False
    assert "search cve:" in t["invoke"]
    assert "{target}" in t["invoke"]        # cve id is passed as the target arg
    assert validate_registry(tools) == []


def test_msf_check_registered_confirm_gated_and_verb_locked():
    from amaterasu.arsenal.registry import load_registry, index_by_name, validate_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "msf-check" in idx
    t = idx["msf-check"]
    assert t["safety"] == "active"
    assert t["requires_confirmation"] is True
    # invoke template only ever runs the non-destructive `check` verb —
    # never a bare {resource} the caller could smuggle a run/exploit command into
    assert "check" in t["invoke"]
    assert "exploit" not in t["invoke"].lower()
    assert "{target}" in t["invoke"]        # module path is passed as the target arg
    assert validate_registry(tools) == []


def test_strix_registered_container_agent_confirm_gated():
    from amaterasu.arsenal.registry import load_registry, index_by_name, validate_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "strix" in idx
    t = idx["strix"]
    assert t["engine"] == "container-agent"
    assert t["safety"] == "exploit"
    assert t["requires_confirmation"] is True
    assert t["scope_required"] is True
    assert "{target}" in t["invoke"]
    assert "--non-interactive" in t["invoke"]
    assert "--max-budget" in t["invoke"]  # no token-level lever exists otherwise
    assert validate_registry(tools) == []


def test_strix_refused_without_confirm():
    from amaterasu.arsenal.runner import run_tool

    def fake_scope_check(target, scope_file):
        return True

    res = run_tool("strix", "https://staging.example.com",
                   scope_check=fake_scope_check, confirm=False)
    assert res.exit_code == 125
    assert res.ran is False
