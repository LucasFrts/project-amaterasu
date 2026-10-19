from amaterasu.agent import personas
from amaterasu.agent.personas import build_context, load_card


def test_load_card_returns_content_for_top_classes():
    assert "CARD: xss" in load_card("xss")
    assert "CARD: business-logic" in load_card("business-logic")
    assert "CARD: idor" in load_card("idor")
    assert load_card("totally-unknown") == ""


def test_card_off_by_default(monkeypatch):
    monkeypatch.delenv("AMATERASU_THIN_SKILLS", raising=False)
    ctx = build_context("hunt", "idor", dedicated=True)
    assert "SKILL CARD" not in ctx  # fat inject path unchanged by default


def test_card_replaces_fat_inject_when_on(monkeypatch):
    monkeypatch.setenv("AMATERASU_THIN_SKILLS", "1")
    thin = build_context("hunt", "idor", dedicated=True)
    monkeypatch.delenv("AMATERASU_THIN_SKILLS", raising=False)
    fat = build_context("hunt", "idor", dedicated=True)
    assert "SKILL CARD (idor)" in thin
    assert "rag_search" in thin  # the card carries the depth pointer
    assert len(thin) < len(fat)  # thin context genuinely smaller


def test_card_absent_class_falls_back_to_normal_inject(monkeypatch):
    monkeypatch.setenv("AMATERASU_THIN_SKILLS", "1")
    # ssrf has no card file -> normal inject, no card block
    ctx = build_context("hunt", "ssrf", dedicated=True)
    assert "SKILL CARD" not in ctx
