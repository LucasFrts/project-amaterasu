from amaterasu.agent import config


def test_constants_present():
    assert config.PIVOT_DEPTH_CAP == 2
    assert config.PROBE_MEMORY_CAP == 20


def test_impact_weight_ranks_impact_above_low_value():
    assert config.impact_weight("rce") > config.impact_weight("open-redirect")
    assert config.impact_weight("idor") > config.impact_weight("open-redirect")


def test_impact_weight_accepts_list_and_blank():
    assert config.impact_weight(["open-redirect", "ssrf"]) == config.impact_weight("ssrf")
    assert config.impact_weight("") == 0.0
    assert config.impact_weight(None) == 0.0
