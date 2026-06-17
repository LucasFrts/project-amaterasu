from amaterasu.agent import personas as P
from amaterasu.agent.dispatch import run_agent
from amaterasu.agent.personas import build_context, load_role, skill_dir_for
from amaterasu.agent.provider import FakeProvider


def test_load_role_strips_frontmatter():
    body = load_role("hunt")
    assert body                                   # persona exists
    assert not body.lstrip().startswith("---")    # YAML frontmatter removed
    assert "name: amaterasu-hunt" not in body


def test_skill_dir_for_maps_classes():
    assert skill_dir_for("xss") == "xss-hunting"
    assert skill_dir_for("ssrf") == "ssrf-hunting"
    assert skill_dir_for("rce") == "rce-injection"        # alias
    assert skill_dir_for("lfi") == "lfi-path-traversal"   # alias
    assert skill_dir_for("") is None
    assert skill_dir_for(None) is None
    assert skill_dir_for("totally-made-up-class") is None


def test_build_context_hunt_with_class_inlines_skill():
    ctx = build_context("hunt", "ssrf")
    assert "AGENT PERSONA (hunt)" in ctx
    assert "# SKILL: ssrf-hunting" in ctx
    assert len(ctx) > 200                         # actual skill text embedded


def test_build_context_hunt_list_picks_first_mappable():
    ctx = build_context("hunt", ["misconfiguration", "ssrf"])
    assert "# SKILL: ssrf-hunting" in ctx          # skips unmappable, finds ssrf


def test_build_context_hunt_root_names_defaults_for_rag():
    ctx = build_context("hunt", "")               # root surface, no class
    assert "AGENT PERSONA (hunt)" in ctx
    assert "rag_search" in ctx
    assert "methodology-mindset" in ctx and "attack-surface-ranking" in ctx


def test_build_context_validate_and_report_have_fixed_skills():
    assert "# SKILL: finding-validation" in build_context("validate")
    assert "# SKILL: report-writing" in build_context("report")


def test_skill_text_is_budget_capped(monkeypatch):
    monkeypatch.setattr(P, "SKILL_BUDGET_CHARS", 50)
    P.load_skill.cache_clear()
    assert len(P.load_skill("ssrf-hunting")) <= 50
    P.load_skill.cache_clear()


def test_run_agent_injects_persona_and_skill_into_prompt():
    p = FakeProvider(['ok ```json\n[]\n```'])
    run_agent("hunt", "task body", ["*.t.com"], provider=p, vuln_class="ssrf")
    sent = p.calls[0]
    assert "AGENT PERSONA (hunt)" in sent
    assert "# SKILL: ssrf-hunting" in sent
    assert "RULES OF ENGAGEMENT" in sent          # ROE still present
    assert "task body" in sent
