"""P1 final-review fixes: cmdi normalization, over-broad config-gate, exemption
keyed on gated_off, source concreteness, hypotheses dedup."""
from __future__ import annotations

from amaterasu.agent.source_miner import mine_source
from amaterasu.agent import orchestrator as orch
from amaterasu.agent import pivots


def _write(tmp_path, rel, text):
    p = tmp_path / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text); return p


def test_cmdi_sink_normalized_to_command_injection(tmp_path):
    _write(tmp_path, "run.js", "function f(req){ return child_process.exec(req.query.cmd); }\n")
    sinks = mine_source(tmp_path)["sinks"]
    classes = {s["vuln_class"] for s in sinks}
    assert "command-injection" in classes, f"cmdi not normalized: {classes}"
    assert "cmdi" not in classes


def test_bare_config_ref_is_not_a_gate(tmp_path):
    # a route merely NEAR a config.* reference (not an if-guard) stays reachable
    _write(tmp_path, "r.js",
           "const base = config.baseUrl;\nrouter.get('/items', itemsHandler);\n")
    routes = mine_source(tmp_path)["routes"]
    hit = [r for r in routes if r["path"] == "/items"][0]
    assert hit["gated_by"] is None, f"false gate: {hit}"


def test_real_if_config_guard_still_detected(tmp_path):
    _write(tmp_path, "r2.js",
           "if (config.experimental) {\n  router.post('/exp', h);\n}\n")
    routes = mine_source(tmp_path)["routes"]
    hit = [r for r in routes if r["path"] == "/exp"][0]
    assert hit["gated_by"] == "config.experimental"


def test_lead_is_exempt_only_for_gated_off():
    assert orch._lead_is_exempt({"source_grounded": True, "sub_type": "gated_off"}) is True
    assert orch._lead_is_exempt({"source_grounded": True, "sub_type": "reachable"}) is False
    assert orch._lead_is_exempt({"vuln_class": "idor"}) is False


def test_source_lead_gets_concreteness_bonus():
    hi = pivots.make_lead(url="https://x/a", host="x", vuln_class="ssrf",
                          seed={"source": "source_miner"})
    lo = pivots.make_lead(url="https://x/b", host="x", vuln_class="ssrf", seed=None)
    assert hi.priority < lo.priority   # lower priority = ranked first (concrete bonus)


def test_merge_hypotheses_dedups():
    h = {"vuln_class": "ssrf", "host": "x", "evidence": {"file": "r.js", "line": 2}}
    existing = [dict(h)]
    merged = orch._merge_hypotheses(existing, [dict(h), {"vuln_class": "rce", "host": "x",
                                                         "evidence": {"file": "u.js", "line": 9}}])
    keys = [(e["vuln_class"], e["evidence"]["file"], e["evidence"]["line"]) for e in merged]
    assert keys.count(("ssrf", "r.js", 2)) == 1   # not duplicated
    assert ("rce", "u.js", 9) in keys
