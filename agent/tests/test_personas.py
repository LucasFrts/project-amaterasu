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


def test_class_collapsing_aliases_still_resolve_skill():
    # after consolidating the alias maps (skill_dir_for normalizes via
    # vuln_catalog._CANON_ALIASES first) these must still resolve the same
    # skill dirs as before the refactor.
    assert skill_dir_for("broken-access-control") == skill_dir_for("auth-bypass")
    assert skill_dir_for("broken-auth") == skill_dir_for("auth-bypass")
    assert skill_dir_for("ato") == skill_dir_for("account-takeover")
    assert skill_dir_for("rce-injection") == skill_dir_for("rce")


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


def test_tech_signals_maps_fingerprint_to_classes():
    from amaterasu.agent.personas import tech_signals
    fp = {"server": {"tech": ["nginx", "Envoy"], "cve": ["CVE-2023-1234"]},
          "client": {"frameworks": [{"name": "react", "version": "18"}]},
          "js": {"endpoints": ["https://h/graphql"]}}
    sigs = tech_signals(fp)
    classes = {s["vuln_class"] for s in sigs}
    assert "request-smuggling" in classes      # nginx/envoy proxy
    assert "graphql" in classes                # graphql endpoint in JS
    assert "xss" in classes                    # react client
    assert any(s["confidence"] >= 0.8 for s in sigs if "cve" in s["signal"].lower())
    assert all(0.0 <= s["confidence"] <= 1.0 for s in sigs)


def test_tech_signals_empty_fingerprint_is_empty():
    from amaterasu.agent.personas import tech_signals
    assert tech_signals({}) == []


def test_triage_persona_loads_and_is_informative():
    body = load_role("triage")
    assert body and not body.lstrip().startswith("---")
    low = body.lower()
    # serious analyst direction + skills/burp/scope context present
    for must in ["triage", "suspected", "confidence", "rag_search", "mcp__burp",
                 "scope", "do not", "json"]:
        assert must in low, must


def test_build_context_triage_is_persona_only():
    ctx = build_context("triage")
    assert "AGENT PERSONA (triage)" in ctx
    assert "# SKILL:" not in ctx                  # triage carries no heavy inline skill


def test_role_frontmatter_matches_policy():
    import re
    from pathlib import Path
    from amaterasu.agent.config import ROLES_DIR
    want = {"triage": "claude-sonnet-5", "hunt": "claude-sonnet-5",
            "validate": "claude-sonnet-5", "report": "claude-haiku-4-5-20251001",
            "recon": "claude-haiku-4-5-20251001"}
    for role, model in want.items():
        text = (Path(ROLES_DIR) / f"{role}.md").read_text(encoding="utf-8")
        m = re.search(r"^model:\s*(\S+)\s*$", text, re.M)
        assert m and m.group(1) == model, (role, m and m.group(1))


def test_senior_persona_loads_and_is_informative():
    body = load_role("senior")
    assert body and not body.lstrip().startswith("---")
    low = body.lower()
    for must in ["senior", "advise", "do not", "read-only", "rag_search",
                 "mcp__burp", "next_steps", "json", "scope"]:
        assert must in low, must


def test_build_context_senior_inlines_a_skill():
    ctx = build_context("senior")
    assert "AGENT PERSONA (senior)" in ctx
    assert "# SKILL: methodology-mindset" in ctx     # fixed skill for the role


def test_hunt_persona_can_emit_consult():
    body = load_role("hunt").lower()
    for must in ["reason", "blocked", "strong_candidate", "unknown_surface",
                 "needs_chaining", "signal", "tried", "senior"]:
        assert must in body, must


def test_new_recon_skill_classes_route_to_skills():
    from amaterasu.agent.personas import skill_dir_for
    assert skill_dir_for("wordpress") == "wordpress-hunting"
    assert skill_dir_for("firebase") == "firebase-hunting"
    assert skill_dir_for("supabase") == "supabase-hunting"
    assert skill_dir_for("grpc") == "grpc-hunting"


def test_tech_signals_emit_new_recon_classes():
    from amaterasu.agent.personas import tech_signals
    fp = {
        "server": {"tech": ["WordPress", "grpc"]},
        "client": {},
        "js": {"endpoints": [
            "https://proj.firebaseio.com/users.json",
            "https://abc.supabase.co/rest/v1/profiles",
        ]},
    }
    classes = {s["vuln_class"] for s in tech_signals(fp)}
    assert {"wordpress", "firebase", "supabase", "grpc"} <= classes


def test_wordpress_fingerprint_injects_wordpress_skill_end_to_end():
    """Fingerprint -> tech_signals -> hunt persona inlines the WP skill body."""
    from amaterasu.agent.personas import tech_signals, build_context
    fp = {"server": {"tech": ["WordPress"]}, "client": {}, "js": {"endpoints": []}}
    sigs = tech_signals(fp)
    # the WP class must be present and route to the WP skill
    classes = [s["vuln_class"] for s in sigs]
    assert "wordpress" in classes
    ctx = build_context("hunt", "wordpress")
    assert "# SKILL: wordpress-hunting" in ctx
    assert len(ctx) > 500                       # real skill text inlined, not empty


from amaterasu.agent.personas import tech_signals


def _classes_for(tech_token):
    fp = {"client": {"frameworks": [{"name": tech_token}]}}
    return {s["vuln_class"] for s in tech_signals(fp)}


def test_react_now_flags_rce_and_supply_chain():
    got = _classes_for("react")
    assert {"xss", "prototype-pollution"} <= got   # classic kept
    assert "rce" in got and "supply-chain" in got  # KB alternatives added


def test_angular_flags_supply_chain():
    assert "supply-chain" in _classes_for("angular")
