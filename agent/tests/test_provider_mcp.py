import json
from pathlib import Path

from amaterasu.agent import provider as prov
from amaterasu.agent.provider import ClaudeCodeProvider, DEFAULT_ALLOWED


class _CP:
    def __init__(self, out):
        self.returncode, self.stdout, self.stderr = 0, out, ""


def _patch_run(monkeypatch, captured):
    def fake_run(cmd, capture_output, text, timeout, **kwargs):
        captured["cmd"] = cmd
        return _CP(json.dumps({"result": "OUT"}))
    monkeypatch.setattr(prov.subprocess, "run", fake_run)


def test_provider_without_mcp_matches_a4a(monkeypatch):
    captured = {}
    _patch_run(monkeypatch, captured)
    ClaudeCodeProvider().complete("p", model="m", max_turns=1, timeout=1, tools_on=False)
    assert "--mcp-config" not in captured["cmd"]
    assert "--allowedTools" not in captured["cmd"]


def test_provider_with_mcp_adds_flags(monkeypatch, tmp_path):
    captured = {}
    _patch_run(monkeypatch, captured)
    cfg = tmp_path / "b.json"
    cfg.write_text("{}")
    ClaudeCodeProvider(mcp_config=cfg).complete("p", model="m", max_turns=1, timeout=1, tools_on=False)
    cmd = captured["cmd"]
    assert "--mcp-config" in cmd and str(cfg) in cmd
    assert "--strict-mcp-config" in cmd
    assert "--allowedTools" in cmd
    joined = cmd[cmd.index("--allowedTools") + 1]
    assert "mcp__burp__*" in joined and "mcp__rag__rag_search" in joined


def test_provider_custom_allowed_tools_drop_burp(monkeypatch, tmp_path):
    captured = {}
    _patch_run(monkeypatch, captured)
    cfg = tmp_path / "b.json"
    cfg.write_text("{}")
    no_burp = [t for t in DEFAULT_ALLOWED if not t.startswith("mcp__burp")]
    ClaudeCodeProvider(mcp_config=cfg, allowed_tools=no_burp).complete(
        "p", model="m", max_turns=1, timeout=1, tools_on=False)
    joined = captured["cmd"][captured["cmd"].index("--allowedTools") + 1]
    assert "mcp__burp__*" not in joined
    assert "mcp__rag__rag_search" in joined


def test_bundle_json_declares_servers():
    # repo-relative, not cwd-relative: agent/tests/ -> agent -> mcp/amaterasu-mcp.json
    bundle = Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json"
    data = json.loads(bundle.read_text())
    # caido removed: dead npm pkg (@caido/mcp-server 404), redundant with burp,
    # and never in DEFAULT_ALLOWED. See agent/AGENT.md.
    # capabilities removed (Task 11, whole-branch review): invoke_capability
    # takes in_scope/confirm straight from the caller with no DEFAULT_ALLOWED
    # -equivalent gate on the interactive path -- see
    # agent/tests/test_capabilities_not_in_tracked_registries.py.
    assert set(data["mcpServers"]) == {"rag", "hackerone", "burp", "arsenal", "chrome", "replay", "memory", "cve"}
