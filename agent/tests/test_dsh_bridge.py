"""Offline tests for the dsh_bridge CLI facade.

Every test calls main([...]) in-process — no subprocess, no network, no LLM.
The fail-closed arsenal paths (no scope / destructive flag / missing
justification) are exercised before any run_tool subprocess would spawn.
"""
from __future__ import annotations

import json

from amaterasu.agent.blackboard import Apex
from amaterasu.agent.dsh_bridge import main


def _out(capsys):
    return json.loads(capsys.readouterr().out)


def test_list_pipeline_is_a_single_full_hunt_entry(capsys):
    assert main(["list", "--kind", "pipeline"]) == 0
    caps = _out(capsys)["capabilities"]
    assert len(caps) == 1
    assert caps[0]["id"] == "full_hunt"
    assert caps[0]["kind"] == "pipeline"


def test_list_arsenal_tool_count_matches_registry(capsys):
    from amaterasu.arsenal.registry import load_registry
    assert main(["list", "--kind", "arsenal_tool"]) == 0
    caps = _out(capsys)["capabilities"]
    assert len(caps) == len(load_registry())
    assert all(c["kind"] == "arsenal_tool" for c in caps)


def test_list_covers_all_four_kinds(capsys):
    assert main(["list"]) == 0
    kinds = {c["kind"] for c in _out(capsys)["capabilities"]}
    assert kinds == {"arsenal_tool", "skill", "persona", "pipeline"}


def test_skill_known_returns_content(capsys):
    assert main(["skill", "sqli-hunting"]) == 0
    res = _out(capsys)
    assert res["name"] == "sqli-hunting"
    assert "SQL injection" in res["content"] or "SQLi" in res["content"]


def test_skill_unknown_is_json_error(capsys):
    assert main(["skill", "definitely-not-a-skill"]) == 1
    assert "error" in _out(capsys)


def test_arsenal_refuses_without_scope_json(capsys):
    assert main(["arsenal", "nuclei", "https://example.com"]) == 1
    assert "fail-closed" in _out(capsys)["error"]


def test_arsenal_unknown_tool_is_error(capsys):
    assert main(["arsenal", "not-a-tool", "https://example.com",
                 "--scope-json", '["example.com"]']) == 1
    assert "curated" in _out(capsys)["error"]


def test_arsenal_refuses_destructive_flag(capsys):
    # --os-shell is not on sqlmap's enumeration-safe allowlist -> refused BEFORE
    # any run_tool subprocess would spawn.
    assert main(["arsenal", "sqlmap", "https://example.com",
                 "--scope-json", '["example.com"]',
                 "--args-json", '["--os-shell"]',
                 "--justification", "confirm a lead"]) == 0
    res = _out(capsys)
    assert res["ran"] is False
    assert "refused: flag" in res["raw"]


def test_arsenal_refuses_aggressive_without_justification(capsys):
    assert main(["arsenal", "sqlmap", "https://example.com",
                 "--scope-json", '["example.com"]']) == 0
    res = _out(capsys)
    assert res["ran"] is False
    assert "aggressive" in res["raw"]


def test_status_reads_fixture_apex(tmp_path, capsys):
    a = Apex(tmp_path / "t.com")
    a.add_subdomain("www.t.com", live=True, tech=[], tier="core")
    sd = a.subdomain("www.t.com")
    sd.state["fingerprint"] = {"server": {"tech": ["nginx"]}}
    sd.save()
    a.save()

    assert main(["status", "t.com", "--out-dir", str(tmp_path)]) == 0
    res = _out(capsys)
    assert res["apex"] == "t.com"
    assert res["status"]["core_hosts"] == 1
    assert res["status"]["core_done"] is True
    assert res["report_exists"] is False


def test_status_no_apex_and_empty_targets(tmp_path, capsys):
    assert main(["status", "--out-dir", str(tmp_path)]) == 0
    res = _out(capsys)
    assert res["apex"] is None
    assert res["status"] is None


def test_report_missing_is_json_error(tmp_path, capsys):
    assert main(["report", "t.com", "--out-dir", str(tmp_path)]) == 1
    assert "report.md" in _out(capsys)["error"]


def test_run_refuses_without_scope_json(capsys):
    assert main(["run", "t.com"]) == 1
    assert "fail-closed" in _out(capsys)["error"]


def test_stdin_json_dispatch_list(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(
        '{"command": "list", "kind": "pipeline"}'))
    assert main(["--stdin-json"]) == 0
    caps = _out(capsys)["capabilities"]
    assert len(caps) == 1 and caps[0]["id"] == "full_hunt"


def test_stdin_json_arsenal_destructive_flag_refused(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({
        "command": "arsenal", "tool": "sqlmap", "target": "https://example.com",
        "scope": ["example.com"], "args": ["--os-shell"], "justification": "lead"})))
    assert main(["--stdin-json"]) == 0
    res = _out(capsys)
    assert res["ran"] is False
    assert "refused: flag" in res["raw"]


def test_stdin_json_unknown_command_is_error(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO('{"command": "nope"}'))
    assert main(["--stdin-json"]) == 1
    assert "unknown command" in _out(capsys)["error"]


def test_cost_missing_events_is_error(tmp_path, capsys):
    assert main(["cost", "t.com", "--out-dir", str(tmp_path)]) == 1
    assert "events.jsonl" in _out(capsys)["error"]


def test_cost_reads_fixture_events(tmp_path, capsys):
    (tmp_path / "t.com").mkdir()
    (tmp_path / "t.com" / "events.jsonl").write_text(
        '{"type":"llm_call","phase":"hunt","host":"t.com",'
        '"detail":{"cost_usd":0.05,"input_tokens":100,"output_tokens":50,'
        '"model":"m","num_turns":2}}\n'
        '{"type":"tool_call","detail":{"tool":"nuclei","duration_ms":1200}}\n')
    assert main(["cost", "t.com", "--out-dir", str(tmp_path)]) == 0
    res = _out(capsys)
    assert res["apex"] == "t.com"
    assert res["cost"]["cost_by_phase"]["hunt"]["cost_usd"] == 0.05
    assert res["cost"]["tool_frequency"]["nuclei"]["count"] == 1


def test_directive_writes_record(tmp_path, capsys):
    assert main(["directive", "t.com", "--out-dir", str(tmp_path),
                 "--seed-host", "www.t.com", "--vuln-class", "idor",
                 "--hint", "capped"]) == 0
    res = _out(capsys)
    assert res["directive"]["seed_host"] == "www.t.com"
    recs = [json.loads(l) for l in
            (tmp_path / "t.com" / "directives.jsonl").read_text().splitlines()
            if l.strip()]
    assert len(recs) == 1 and recs[0]["vuln_class"] == "idor"


def test_directive_requires_seed_host(tmp_path, capsys):
    assert main(["directive", "t.com", "--out-dir", str(tmp_path),
                 "--seed-host", "", "--vuln-class", "idor"]) == 1
    assert "seed_host" in _out(capsys)["error"]


def test_pipeline_cmd_everything_on():
    from pathlib import Path
    import argparse
    from amaterasu.agent.dsh_bridge import _pipeline_cmd
    a = argparse.Namespace(
        apex="stripchat.com", phases=None, provider="hybrid", model=None,
        egress="proxy", tier="all", max_hunts=None, mock=False,
        recon_strategist=True, payload_forge="on", crawl=True,
        auth_transport="browser", burp="auto", compact_hunt=True,
        out_dir="targets")
    cmd = _pipeline_cmd(a, Path("/tmp/scope"))
    assert cmd[cmd.index("--provider") + 1] == "hybrid"
    assert cmd[cmd.index("--egress") + 1] == "proxy"
    assert cmd[cmd.index("--tier") + 1] == "all"
    assert "--recon-strategist" in cmd
    assert cmd[cmd.index("--payload-forge") + 1] == "on"
    assert "--crawl" in cmd
    assert cmd[cmd.index("--auth-transport") + 1] == "browser"
    assert cmd[cmd.index("--burp") + 1] == "auto"
    assert "--compact-hunt" in cmd
    assert "--mock" not in cmd


def test_pipeline_cmd_defaults_stay_minimal():
    from pathlib import Path
    import argparse
    from amaterasu.agent.dsh_bridge import _pipeline_cmd
    a = argparse.Namespace(
        apex="t.com", phases="recon", provider=None, model=None, egress=None,
        tier=None, max_hunts=None, mock=False, recon_strategist=False,
        payload_forge=None, crawl=False, auth_transport=None, burp=None,
        compact_hunt=False, out_dir="targets")
    cmd = _pipeline_cmd(a, Path("/tmp/scope"))
    assert "--provider" not in cmd
    assert "--recon-strategist" not in cmd
    assert "--crawl" not in cmd
    assert "--compact-hunt" not in cmd
