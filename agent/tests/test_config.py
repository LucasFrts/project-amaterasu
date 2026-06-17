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
