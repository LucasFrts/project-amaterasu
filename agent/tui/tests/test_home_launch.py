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


def test_plan_hunt_refuses_not_raises_on_an_over_long_apex(tmp_path):
    """Task 7 minor: `Path.is_dir()` raises `OSError: ENAMETOOLONG` on a
    pathologically long path component (not in pathlib's own
    `_IGNORED_ERRNOS`) -- `_apex_dir_and_refusal`'s own contract is "never
    raise, refuse instead", and this is the one case it didn't honor."""
    huge = "a" * 5000
    plan = L.plan_hunt(huge, targets_dir=tmp_path)  # must not raise
    assert plan.refusal is not None
    assert plan.argv == ()


def test_plan_hunt_missing_scope_file_refuses(tmp_path):
    _seed_target(tmp_path, "noscopeyet.com", scope_lines=None)
    plan = L.plan_hunt("noscopeyet.com", targets_dir=tmp_path)
    assert plan.refusal is not None
    assert plan.argv == ()


# ---------------------------------------------------------------------------
# Task 7 minor -- _is_safe_token must refuse '/' AND ':', not just '..'.
# A '/' lets the orchestrator's positional apex and --scope disagree in
# spelling (a nested apex under targets_dir with no real escape); ':'
# has no legitimate apex use either.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("unsafe_apex", ["a.com/b.com", "a.com:8080", "/a.com", "a.com/"])
def test_is_safe_token_rejects_slash_and_colon(unsafe_apex):
    assert L._is_safe_token(unsafe_apex) is False


def test_plan_hunt_refuses_a_nested_apex_even_when_the_nested_dir_really_exists(tmp_path):
    """Isolates the character-safety refusal from the (separate) is_dir()
    refusal: seed the NESTED directory for real, so a plan that only
    checked is_dir() would otherwise succeed. A '/' in the apex lets the
    orchestrator's positional apex arg and --scope disagree in spelling --
    refused on character safety alone, before is_dir() is ever reached."""
    nested = tmp_path / "a.com" / "b.com"
    nested.mkdir(parents=True)
    (nested / "program.txt").write_text("a.com/b.com\n", encoding="utf-8")
    plan = L.plan_hunt("a.com/b.com", targets_dir=tmp_path)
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
    _seed_target(tmp_path, "juiceshop", scope_lines=("127.0.0.1",))
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="juiceshop", target=None,
                        targets_dir=tmp_path, registry_fn=reg, egress="off")
    assert plan.refusal is None
    assert "--egress" in plan.argv
    i = plan.argv.index("--egress")
    assert plan.argv[i + 1] == "off"


def test_plan_hunt_sandbox_apex_keeps_egress_off(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop", scope_lines=("127.0.0.1",))
    plan = L.plan_hunt("juiceshop", targets_dir=tmp_path)
    assert plan.refusal is None
    assert tuple(plan.argv) == tuple(picker.launch_argv_for("juiceshop"))
    assert "--egress" in plan.argv


# ---------------------------------------------------------------------------
# F16/F5 (Stage 5 correction round): '--egress off' must be decided from
# program.txt's own declared scope, not the directory name alone. A folder
# named exactly like the sandbox allowlist whose program.txt lists a real
# routable host must never get bare-IP egress, whether the operator asks
# for it explicitly (plan_tool) or it would be the silent default
# (plan_hunt/plan_phases).
# ---------------------------------------------------------------------------

def test_plan_tool_egress_off_refused_when_name_sandbox_but_scope_is_live(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop", scope_lines=("example.com",))
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="juiceshop", target=None,
                        targets_dir=tmp_path, registry_fn=reg, egress="off")
    assert plan.refusal is not None
    assert "egress" in plan.refusal.lower()
    assert plan.argv == ()


def test_plan_hunt_never_contains_egress_off_when_name_sandbox_but_scope_is_live(
        tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop", scope_lines=("example.com",))
    plan = L.plan_hunt("juiceshop", targets_dir=tmp_path)
    assert plan.refusal is None
    assert not ("--egress" in plan.argv and
                plan.argv[plan.argv.index("--egress") + 1] == "off")


def test_plan_tool_default_egress_is_not_off_when_name_sandbox_but_scope_is_live(
        tmp_path, monkeypatch):
    """plan_tool's own default-egress selection (no explicit `egress=`
    kwarg at all) must go through the same combined name+scope predicate,
    not just the explicit-request path above."""
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop", scope_lines=("example.com",))
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="juiceshop", target=None,
                        targets_dir=tmp_path, registry_fn=reg)
    assert plan.refusal is None
    i = plan.argv.index("--egress")
    assert plan.argv[i + 1] != "off"


def test_plan_hunt_never_contains_egress_off_for_a_juiceshop_prefixed_live_fqdn(
        tmp_path, monkeypatch):
    """Task 8 survivor 4 (re-adjudicated, C6): the old dotted/dashed PREFIX
    rule on `is_sandbox_apex` read `juiceshop.acme.com` as sandbox, so this
    whole-argv assertion would have failed before the fix -- a live
    third-party FQDN must never carry `--egress off` ANYWHERE in the argv,
    not just "not immediately after --egress"."""
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop.acme.com")
    plan = L.plan_hunt("juiceshop.acme.com", targets_dir=tmp_path)
    assert plan.refusal is None
    assert not ("--egress" in plan.argv and
                plan.argv[plan.argv.index("--egress") + 1] == "off")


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
    # requires_confirmation=False here matches the REAL catalog shape for
    # fuxploider (safety=active, requires_confirmation=False) — it must still
    # come out needs_confirm=True, via the human-run-only/danger-text path,
    # not via a fabricated requires_confirmation=True that would mask the gap
    # Finding 2/10/13 describe.
    reg = _registry([_tool_row("subfinder"),
                      _tool_row("fuxploider", safety="active", requires_confirmation=False,
                                what_for="a bypass that writes test files server-side")])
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


# ---------------------------------------------------------------------------
# Findings 1/4/7/12 — argv's --scope must come from the SAME targets_dir the
# preflight validated, not from config.TARGETS_DIR, whether or not the two
# happen to coincide. Deliberately does NOT monkeypatch config.TARGETS_DIR
# (every other test does, which is exactly what hid this divergence): this
# test fails on the old code, where argv's --scope was always
# config.TARGETS_DIR/<apex> regardless of the targets_dir passed in.
# ---------------------------------------------------------------------------

def test_plan_hunt_scope_matches_injected_targets_dir_not_config_default(tmp_path):
    _seed_target(tmp_path, "onlyhere.com")
    plan = L.plan_hunt("onlyhere.com", targets_dir=tmp_path)
    assert plan.refusal is None
    i = plan.argv.index("--scope")
    assert plan.argv[i + 1] == str(tmp_path / "onlyhere.com")
    assert str(tmp_path / "onlyhere.com") in plan.summary


def test_plan_phases_scope_matches_injected_targets_dir_not_config_default(tmp_path):
    _seed_target(tmp_path, "onlyhere.com")
    plan = L.plan_phases("onlyhere.com", ["recon"], targets_dir=tmp_path)
    assert plan.refusal is None
    i = plan.argv.index("--scope")
    assert plan.argv[i + 1] == str(tmp_path / "onlyhere.com")


# ---------------------------------------------------------------------------
# Findings 2/5/10/13 — the human-run-only tier (real writes/floods, not just
# requires_confirmation) must be labelled on the confirm card, sourced from
# the REAL catalog (not a fabricated row that inverts the data under test).
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["fuxploider", "multipart-mutator", "h1-race",
                                   "zero-day-fuzzer"])
def test_human_run_only_tools_labelled_from_real_catalog(tmp_path, monkeypatch, name):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "acme.com")
    plan = L.plan_tool(name, apex="acme.com", target="https://acme.com", targets_dir=tmp_path)
    assert plan.refusal is None
    assert plan.needs_confirm_flag is True
    assert plan.warnings, f"{name} must carry a non-empty warning on its confirm card"
    assert name in plan.warnings[0]


def test_launchable_tools_labels_real_human_only_tools():
    rows = L.launchable_tools()
    by_name = {r["name"]: r for r in rows}
    for name in ("fuxploider", "multipart-mutator", "h1-race", "zero-day-fuzzer"):
        assert by_name[name]["needs_confirm"] is True, (
            f"{name} must be labelled needs_confirm from the real catalog")


# ---------------------------------------------------------------------------
# Findings 3/14 — egress tier always named in summary, and plan_tool's
# default (no explicit egress) must produce a RUNNABLE argv: the runner
# back-compat-defaults a missing --egress to 'off' and then refuses a
# non-loopback target outright, so "no flag emitted" was a silent no-op.
# ---------------------------------------------------------------------------

def test_plan_tool_default_egress_is_proxy_for_live_apex_and_named_in_summary(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "livecorp.com")
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="livecorp.com", target="https://livecorp.com",
                        targets_dir=tmp_path, registry_fn=reg)
    assert plan.refusal is None
    i = plan.argv.index("--egress")
    assert plan.argv[i + 1] == "proxy"
    assert "proxy" in plan.summary


def test_plan_tool_default_egress_is_off_for_sandbox_apex(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop", scope_lines=("127.0.0.1",))
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="juiceshop", target=None,
                        targets_dir=tmp_path, registry_fn=reg)
    assert plan.refusal is None
    i = plan.argv.index("--egress")
    assert plan.argv[i + 1] == "off"


def test_plan_hunt_summary_names_egress_tier(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "livecorp.com")
    plan = L.plan_hunt("livecorp.com", targets_dir=tmp_path)
    assert "proxy" in plan.summary


# ---------------------------------------------------------------------------
# Finding 6/15 — `extra` must be honoured (validated + reflected into argv)
# or refused by name; it may never be silently dropped.
# ---------------------------------------------------------------------------

def test_plan_hunt_extra_egress_off_on_live_apex_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "livecorp.com")
    plan = L.plan_hunt("livecorp.com", targets_dir=tmp_path, extra={"egress": "off"})
    assert plan.refusal is not None
    assert "egress" in plan.refusal.lower()
    assert plan.argv == ()


def test_plan_hunt_extra_crawl_and_max_hunts_reflected_in_argv(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop")
    plan = L.plan_hunt("juiceshop", targets_dir=tmp_path,
                        extra={"crawl": True, "max_hunts": 7})
    assert plan.refusal is None
    assert "--crawl" in plan.argv
    i = plan.argv.index("--max-hunts")
    assert plan.argv[i + 1] == "7"


def test_plan_hunt_extra_unknown_key_refuses_by_name(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "juiceshop")
    plan = L.plan_hunt("juiceshop", targets_dir=tmp_path, extra={"nope": 1})
    assert plan.refusal is not None
    assert "nope" in plan.refusal
    assert plan.argv == ()


def test_plan_phases_extra_unknown_key_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    plan = L.plan_phases("a.com", ["recon"], targets_dir=tmp_path, extra={"bogus": True})
    assert plan.refusal is not None
    assert plan.argv == ()


# ---------------------------------------------------------------------------
# Finding 9 — egress must be a strict, exact member of {"proxy","direct","off"}
# (never normalized into one) and a non-str value must refuse, not land in
# argv and blow up the spawn with a TypeError downstream.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_egress", ["OFF", " off", "off ", "0ff",
                                          "proxy; id", "off --i-know-this-leaks"])
def test_plan_tool_rejects_malformed_egress_strings(tmp_path, monkeypatch, bad_egress):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="a.com", target=None,
                        targets_dir=tmp_path, registry_fn=reg, egress=bad_egress)
    assert plan.refusal is not None
    assert plan.argv == ()


@pytest.mark.parametrize("bad_egress", [1, ["off"], {"off": True}])
def test_plan_tool_rejects_non_string_egress(tmp_path, monkeypatch, bad_egress):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    reg = _registry([_tool_row("subfinder")])
    plan = L.plan_tool("subfinder", apex="a.com", target=None,
                        targets_dir=tmp_path, registry_fn=reg, egress=bad_egress)
    assert plan.refusal is not None
    assert plan.argv == ()
    for tok in plan.argv:
        assert isinstance(tok, str)


# ---------------------------------------------------------------------------
# Finding 11 — plan_phases must never raise on a malformed `phases` shape; it
# refuses instead, for every shape "nothing may raise" has to cover.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_phases", [
    ["recon", None], [1], [["recon"]], "recon", {"recon": 1}, 42,
])
def test_plan_phases_never_raises_on_malformed_shape(tmp_path, monkeypatch, bad_phases):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _seed_target(tmp_path, "a.com")
    plan = L.plan_phases("a.com", bad_phases, targets_dir=tmp_path)
    assert plan.refusal is not None
    assert plan.argv == ()
