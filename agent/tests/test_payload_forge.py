from amaterasu.agent import config as cfg
from amaterasu.agent.personas import build_context


def test_payload_config_constants():
    assert cfg.PAYLOAD_MAX_SCENARIOS == 6
    assert cfg.PAYLOAD_MAX_VARIANTS_PER_BASE == 3
    assert cfg.PAYLOAD_MAX_BYTES == 4096
    assert cfg.PAYLOAD_SLEEP_MAX_S == 10


def test_forge_budget_has_a_floor_and_scales():
    assert cfg.forge_budget(0) == 4
    assert cfg.forge_budget(1) == 4
    assert cfg.forge_budget(10) == 20


def test_payload_classes_all_have_mutators():
    from amaterasu.agent.payload_mutate import MUTATORS_FOR_CLASS
    assert cfg.PAYLOAD_CLASSES <= set(MUTATORS_FOR_CLASS)


def test_payload_smith_model_and_thinking():
    assert cfg.model_for("payload_smith") == cfg.MODEL_MID
    assert cfg.thinking_for("payload_smith") == (True, "high")


def test_payload_smith_persona_loads_with_its_skill():
    ctx = build_context("payload_smith")
    assert "AGENT PERSONA (payload_smith)" in ctx
    assert "SKILL: payloads-waf-bypass" in ctx
