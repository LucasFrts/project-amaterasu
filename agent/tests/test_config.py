from amaterasu.agent import config


def test_phases_include_fingerprint_and_triage():
    assert config.PHASES == ["recon", "fingerprint", "rank", "triage",
                             "hunt", "validate", "report"]


def test_new_knobs_present():
    assert config.SPECIALIZED_PER_HOST >= 1
    assert isinstance(config.TRIAGE_MAX_TURNS, int) and config.TRIAGE_MAX_TURNS > 0
