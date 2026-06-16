from amaterasu.arsenal.tool_cards import render_card, card_tier

TOOL = {
    "name": "nuclei", "category": "vuln-scan", "safety": "passive",
    "scope_required": True, "invoke": "nuclei -u {target}",
    "when_to_use": "after recon to flag known CVEs",
    "what_for": "known-vuln signature detection",
    "avoid_when": "not for novel/logic bugs",
}


def test_render_card_frontmatter_and_context():
    out = render_card(TOOL)
    assert out.startswith("---\n")
    assert "name: nuclei" in out
    assert "doc_id: tool-nuclei" in out
    assert "impact_tier: 2" in out                 # scanner -> tier 2
    assert "safety: passive" in out
    assert "**When to use:**" in out
    assert "after recon to flag known CVEs" in out
    assert "**Avoid when:**" in out


def test_card_tier_by_role():
    # spec §12: exploit -> 0, scanner -> 2, recon -> 3
    assert card_tier({"safety": "exploit", "category": "exploit"}) == 0
    assert card_tier({"safety": "passive", "category": "vuln-scan"}) == 2
    assert card_tier({"safety": "active", "category": "sqli"}) == 2
    assert card_tier({"safety": "passive", "category": "recon"}) == 3
    assert card_tier({"safety": "passive", "category": "osint"}) == 3


def test_exploit_tool_is_tier0():
    out = render_card(dict(TOOL, name="msf", category="exploit", safety="exploit"))
    assert "impact_tier: 0" in out
