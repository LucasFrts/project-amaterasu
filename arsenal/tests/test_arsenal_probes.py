import importlib.util
import json
from pathlib import Path

_DEP = Path(__file__).resolve().parent.parent.parent / "dependencies"


def _load(mod):
    spec = importlib.util.spec_from_file_location(mod, _DEP / f"{mod}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_diff_responses_flags_significant_change():
    rd = _load("response_differ")
    base = {"status": 200, "body": "hello world " * 20, "elapsed_ms": 100.0}
    var = {"status": 500, "body": "error", "elapsed_ms": 120.0}
    d = rd.diff_responses(base, var)
    assert d["status_changed"] is True
    assert d["significant"] is True


def test_diff_responses_ignores_noise():
    rd = _load("response_differ")
    base = {"status": 200, "body": "hello world", "elapsed_ms": 100.0}
    var = {"status": 200, "body": "hello world", "elapsed_ms": 103.0}
    d = rd.diff_responses(base, var)
    assert d["significant"] is False
    assert d["similarity"] == 1.0


def test_sspp_payloads_cover_proto_keys():
    s = _load("sspp_probe")
    blobs = s.sspp_payloads()
    flat = json.dumps(blobs)
    assert "__proto__" in flat
    assert "constructor" in flat
    assert len(blobs) >= 3


def test_detect_sspp_flags_510():
    s = _load("sspp_probe")
    assert s.detect_sspp(200, 510) is True
    assert s.detect_sspp(200, 200) is False
    assert s.detect_sspp(500, 500) is False   # already erroring → not a signal


def test_find_cspt_sinks_detects_fetch_with_path_input():
    c = _load("cspt_finder")
    js = 'const id = location.hash.slice(1); fetch(`/api/items/${id}/info`).then(r=>r.json())'
    hits = c.find_cspt_sinks(js)
    assert any(h["sink"] == "fetch" for h in hits)


def test_find_cspt_sinks_ignores_static_fetch():
    c = _load("cspt_finder")
    js = 'fetch("/api/static/config.json")'
    assert c.find_cspt_sinks(js) == []


def test_rank_candidates_orders_by_source_agreement():
    o = _load("origin_ip_unmask")
    ranked = o.rank_candidates({
        "crtsh": ["1.1.1.1", "2.2.2.2"],
        "dns_history": ["2.2.2.2"],
        "favicon": ["2.2.2.2", "3.3.3.3"],
    })
    assert ranked[0]["ip"] == "2.2.2.2"
    assert ranked[0]["score"] == 3
    assert set(ranked[0]["sources"]) == {"crtsh", "dns_history", "favicon"}


def test_rank_candidates_empty():
    o = _load("origin_ip_unmask")
    assert o.rank_candidates({"crtsh": [], "dns_history": [], "favicon": []}) == []


from amaterasu.arsenal.registry import load_registry
from amaterasu.rag.config import ARSENAL_SKILLS

# Legacy claude-bug-bounty orchestrator carryovers not wired into amaterasu's
# phase machine. TODO: triage — prune dead vs surface; then shrink this set.
LEGACY_UNSURFACED = {
    "recon-engine", "vuln-scanner", "cve-scan", "secrets-hunter", "cicd-scanner",
    "h1-idor-scanner", "h1-oauth-tester", "h1-race", "zero-day-fuzzer",
    "multipart-mutator", "scope-aggregator", "spray-orchestrator",
}


def _skill_bodies() -> str:
    return "\n".join(p.read_text(encoding="utf-8")
                     for p in ARSENAL_SKILLS.glob("*/SKILL.md"))


def test_every_cbb_probe_named_in_a_skill():
    probes = [t["name"] for t in load_registry()
              if t.get("engine") == "cbb-script" and t.get("name")
              and t["name"] not in LEGACY_UNSURFACED]
    assert probes, "no surfaceable cbb-script probes registered"
    bodies = _skill_bodies()
    missing = [p for p in probes if p not in bodies]
    assert not missing, f"cbb-script probes not named in any skill: {missing}"


def _assert_probe_block(skill: str, probe: str):
    text = (ARSENAL_SKILLS / skill / "SKILL.md").read_text(encoding="utf-8")
    assert "## Probe (A3 runner)" in text, f"{skill}: missing probe block"
    assert probe in text, f"{skill}: probe {probe!r} not named"


def test_sspp_probe_pointer_in_prototype_pollution():
    _assert_probe_block("prototype-pollution", "sspp-probe")


def test_cspt_finder_pointer_in_lfi_path_traversal():
    _assert_probe_block("lfi-path-traversal", "cspt-finder")


def test_origin_ip_unmask_pointer_in_recon_leak_hunting():
    _assert_probe_block("recon-leak-hunting", "origin-ip-unmask")


def test_response_differ_pointer_in_finding_validation():
    _assert_probe_block("finding-validation", "response-differ")


def test_external_tool_arsenal_describes_real_registry():
    text = (ARSENAL_SKILLS / "external-tool-arsenal" / "SKILL.md").read_text(encoding="utf-8")
    assert "tools.yaml" in text, "must point at the real registry"
    assert "runner list" in text, "must name the live-inventory command"
    assert "cbb-script" in text, "must mention the cbb-script engine"
    # the 4 probes are surfaced here too
    for probe in ("response-differ", "sspp-probe", "cspt-finder", "origin-ip-unmask"):
        assert probe in text, f"missing probe mention: {probe}"
    # the stale legacy claim is gone
    assert "knows about ~50 tools" not in text, "stale legacy inventory line still present"
