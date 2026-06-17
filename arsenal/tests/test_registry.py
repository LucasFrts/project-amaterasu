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
