"""Tests for `agent.tui.home.launch` — argv construction + fail-closed preflight.

Every `plan_*` function must return a `LaunchPlan` for any operator input, never
raise, and refuse (empty argv) rather than hand back an argv that could touch an
out-of-scope host or spawn without an explicit tool-confirm."""
from __future__ import annotations

import pytest

from amaterasu.agent import config
from amaterasu.agent.tui import picker
from amaterasu.agent.tui.home import launch as L


def _seed_target(tmp_path, apex, *, scope_lines=("example.com",)):
    d = tmp_path / apex
    d.mkdir(parents=True)
    if scope_lines is not None:
        (d / "program.txt").write_text("\n".join(scope_lines) + "\n", encoding="utf-8")
    return d


def _registry(rows):
    def _fn():
        return rows
    return _fn


def _tool_row(name, *, safety="passive", requires_confirmation=False, what_for="probe it"):
    return {"name": name, "category": "recon", "engine": "kali", "invoke": f"{name} {{target}}",
            "target_arg": "target", "scope_required": True, "safety": safety,
            "output": "lines", "requires_confirmation": requires_confirmation,
            "when_to_use": "x", "what_for": what_for, "avoid_when": "x"}


# ---------------------------------------------------------------------------
# plan_hunt
# ---------------------------------------------------------------------------

def test_plan_hunt_matches_picker_launch_argv_for(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    plan = L.plan_hunt("a.com", targets_dir=tmp_path)
    assert plan.refusal is None
    assert plan.argv == tuple(picker.launch_argv_for("a.com"))
    assert plan.kind == "hunt"


def test_plan_hunt_missing_dir_refuses(tmp_path):
    plan = L.plan_hunt("ghost.com", targets_dir=tmp_path)
    assert plan.refusal is not None
    assert plan.argv == ()
    assert L.is_launchable(plan) is False


def test_plan_hunt_missing_scope_file_refuses(tmp_path):
    _seed_target(tmp_path, "noscopeyet.com", scope_lines=None)
    plan = L.plan_hunt("noscopeyet.com", targets_dir=tmp_path)
    assert plan.refusal is not None
    assert plan.argv == ()


# ---------------------------------------------------------------------------
# plan_phases
# ---------------------------------------------------------------------------

def test_plan_phases_canonical_order(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    plan = L.plan_phases("a.com", ["triage", "recon"], targets_dir=tmp_path)
    assert plan.refusal is None
    assert "--phases" in plan.argv
    i = plan.argv.index("--phases")
    assert plan.argv[i + 1] == "recon,triage"


def test_plan_phases_unknown_phase_refuses(tmp_path):
    _seed_target(tmp_path, "a.com")
    plan = L.plan_phases("a.com", ["recon", "nope"], targets_dir=tmp_path)
    assert plan.refusal is not None
    assert "nope" in plan.refusal
    assert plan.argv == ()


def test_plan_phases_empty_refuses(tmp_path):
    _seed_target(tmp_path, "a.com")
    plan = L.plan_phases("a.com", [], targets_dir=tmp_path)
    assert plan.refusal is not None
    assert plan.argv == ()


def test_plan_phases_duplicate_deduped_no_refusal(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    plan = L.plan_phases("a.com", ["recon", "recon", "triage"], targets_dir=tmp_path)
    assert plan.refusal is None
    i = plan.argv.index("--phases")
    assert plan.argv[i + 1] == "recon,triage"


def test_selectable_phases_matches_config_phases():
    assert set(L.selectable_phases()) == set(config.PHASES)
    assert set(config.PHASES) == set(L.selectable_phases())
    assert L.selectable_phases() == tuple(config.PHASES)


# ---------------------------------------------------------------------------
# egress fail-closed on live (non-sandbox) apexes
# ---------------------------------------------------------------------------

def test_plan_hunt_never_contains_egress_off_for_live_apex(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "livecorp.com")
    plan = L.plan_hunt("livecorp.com", targets_dir=tmp_path)
    assert "--egress" not in plan.argv or "off" not in plan.argv


def test_plan_tool_egress_off_refused_for_live_apex(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "livecorp.com")
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="livecorp.com", target=None,
                        targets_dir=tmp_path, registry_fn=reg, egress="off")
    assert plan.refusal is not None
    assert "egress" in plan.refusal.lower()
    assert plan.argv == ()


def test_plan_tool_egress_off_allowed_for_sandbox_apex(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop")
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="juiceshop", target=None,
                        targets_dir=tmp_path, registry_fn=reg, egress="off")
    assert plan.refusal is None
    assert "--egress" in plan.argv
    i = plan.argv.index("--egress")
    assert plan.argv[i + 1] == "off"


def test_plan_hunt_sandbox_apex_keeps_egress_off(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop")
    plan = L.plan_hunt("juiceshop", targets_dir=tmp_path)
    assert plan.refusal is None
    assert tuple(plan.argv) == tuple(picker.launch_argv_for("juiceshop"))
    assert "--egress" in plan.argv


# ---------------------------------------------------------------------------
# plan_tool
# ---------------------------------------------------------------------------

def test_plan_tool_unknown_tool_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("not-a-real-tool", apex="a.com", target=None,
                        targets_dir=tmp_path, registry_fn=reg)
    assert plan.refusal is not None
    assert plan.argv == ()


def test_plan_tool_exploit_needs_confirm_flag_and_withholds_confirm_by_default(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    reg = _registry([_tool_row("sqlmap", safety="exploit", requires_confirmation=True,
                                what_for="runs SQLMap against the target")])
    plan = L.plan_tool("sqlmap", apex="a.com", target="https://a.com",
                        targets_dir=tmp_path, registry_fn=reg)
    assert plan.refusal is None
    assert plan.needs_confirm_flag is True
    assert "--confirm" not in plan.argv
    assert any("sqlmap" in w.lower() for w in plan.warnings)


def test_plan_tool_exploit_confirm_true_adds_confirm_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    reg = _registry([_tool_row("sqlmap", safety="exploit", requires_confirmation=True)])
    plan = L.plan_tool("sqlmap", apex="a.com", target="https://a.com",
                        targets_dir=tmp_path, registry_fn=reg, confirm=True)
    assert "--confirm" in plan.argv


def test_plan_tool_passive_tool_never_needs_confirm(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    reg = _registry([_tool_row("subfinder", safety="passive", requires_confirmation=False)])
    plan = L.plan_tool("subfinder", apex="a.com", target=None,
                        targets_dir=tmp_path, registry_fn=reg, confirm=True)
    assert plan.needs_confirm_flag is False
    assert "--confirm" not in plan.argv


def test_plan_tool_argv_scope_and_never_allow_or_leaks(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="a.com", target=None,
                        targets_dir=tmp_path, registry_fn=reg)
    assert plan.refusal is None
    scope_idx = plan.argv.index("--scope")
    assert plan.argv[scope_idx + 1] == str(tmp_path / "a.com")
    assert "--allow" not in plan.argv
    assert "--i-know-this-leaks" not in plan.argv


def test_launchable_tools_includes_catalog_only_tools_labelled(tmp_path):
    reg = _registry([_tool_row("subfinder"),
                      _tool_row("fuxploider", safety="active", requires_confirmation=True)])
    rows = L.launchable_tools(registry_fn=reg)
    names = {r["name"] for r in rows}
    assert names == {"subfinder", "fuxploider"}
    fux = next(r for r in rows if r["name"] == "fuxploider")
    assert fux["safety"] == "active"
    assert fux["needs_confirm"] is True
    sub = next(r for r in rows if r["name"] == "subfinder")
    assert sub["needs_confirm"] is False


# ---------------------------------------------------------------------------
# Input sanitization — never build a shell-dangerous argv
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_apex", [
    "a; rm -rf /", "a com", "../etc", "-rf", "a\ncom", "a`id`", "a$(id)", "a|b",
])
def test_plan_hunt_rejects_dangerous_apex(tmp_path, bad_apex):
    plan = L.plan_hunt(bad_apex, targets_dir=tmp_path)
    assert plan.refusal is not None
    assert plan.argv == ()


@pytest.mark.parametrize("bad_tool", [
    "sqlmap; rm -rf /", "sql map", "../sqlmap", "-rf", "a\nb", "a`id`",
])
def test_plan_tool_rejects_dangerous_tool_name(tmp_path, monkeypatch, bad_tool):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool(bad_tool, apex="a.com", target=None,
                        targets_dir=tmp_path, registry_fn=reg)
    assert plan.refusal is not None
    assert plan.argv == ()


def test_no_argv_element_starts_with_dash_unless_an_emitted_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    known_flags = {"-m", "--scope", "--phases", "--egress", "--confirm", "--target"}
    plan = L.plan_phases("a.com", ["recon", "triage"], targets_dir=tmp_path)
    for i, tok in enumerate(plan.argv):
        if tok.startswith("-"):
            assert tok in known_flags, f"unexpected flag-like token {tok!r} in argv"


# ---------------------------------------------------------------------------
# LaunchPlan shape
# ---------------------------------------------------------------------------

def test_launch_plan_is_frozen_and_argv_is_tuple(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    plan = L.plan_hunt("a.com", targets_dir=tmp_path)
    assert isinstance(plan.argv, tuple)
    with pytest.raises(Exception):
        plan.argv = ("x",)


def test_is_launchable_false_when_refused(tmp_path):
    plan = L.plan_hunt("ghost.com", targets_dir=tmp_path)
    assert L.is_launchable(plan) is False


def test_is_launchable_true_when_not_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    plan = L.plan_hunt("a.com", targets_dir=tmp_path)
    assert L.is_launchable(plan) is True
