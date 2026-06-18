from amaterasu.agent import config


def test_phases_include_fingerprint_and_triage():
    assert config.PHASES == ["recon", "fingerprint", "rank", "triage",
                             "hunt", "validate", "report"]


def test_new_knobs_present():
    assert config.SPECIALIZED_PER_HOST >= 1
    assert isinstance(config.TRIAGE_MAX_TURNS, int) and config.TRIAGE_MAX_TURNS > 0


def test_model_for_phase_policy():
    from amaterasu.agent.config import (model_for, MODEL_MID, MODEL_CHEAP)
    assert model_for("triage") == MODEL_MID
    assert model_for("validate") == MODEL_MID
    assert model_for("report") == MODEL_CHEAP


def test_model_for_hunt_cases():
    from amaterasu.agent.config import (model_for, MODEL_MID, MODEL_CHEAP)
    assert model_for("hunt", case="seed") == MODEL_MID
    assert model_for("hunt", case="root") == MODEL_CHEAP
    assert model_for("hunt", case="suspected", seed={"confidence": 0.6}) == MODEL_MID
    assert model_for("hunt", case="suspected", seed={"confidence": 0.59}) == MODEL_CHEAP
    assert model_for("hunt", case="suspected", seed=None) == MODEL_CHEAP   # no score -> cheap


def test_model_heavy_never_a_phase_default():
    from amaterasu.agent.config import PHASE_MODELS, MODEL_HEAVY
    assert MODEL_HEAVY not in PHASE_MODELS.values()


def test_consult_budget_is_proportional():
    from amaterasu.agent.config import consult_budget
    assert consult_budget(0) == 1       # floor
    assert consult_budget(1) == 1
    assert consult_budget(5) == 1
    assert consult_budget(6) == 2       # ceil(6/5)
    assert consult_budget(20) == 4


def test_consult_constants_present():
    from amaterasu.agent import config
    assert "blocked" in config.CONSULT_REASONS and "needs_chaining" in config.CONSULT_REASONS
    assert config.CONSULT_PER_LEAD == 1
    assert config.CONSULT_ROUND_CAP == 2
    assert "rce" in config.IMPACT_CLASSES and "ssrf" in config.IMPACT_CLASSES
