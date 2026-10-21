from amaterasu.agent.config import cve_analyst_model, MODEL_CHEAP, MODEL_MID


def test_cve_flag_off_always_mid():
    assert cve_analyst_model(has_cve_lead=False, on_signal=False, override=None) == MODEL_MID
    assert cve_analyst_model(has_cve_lead=True, on_signal=False, override=None) == MODEL_MID


def test_cve_flash_when_no_lead():
    assert cve_analyst_model(has_cve_lead=False, on_signal=True, override=None) == MODEL_CHEAP


def test_cve_pro_on_real_lead():
    assert cve_analyst_model(has_cve_lead=True, on_signal=True, override=None) == MODEL_MID


def test_cve_override_wins():
    assert cve_analyst_model(has_cve_lead=False, on_signal=True, override="x-model") == "x-model"
