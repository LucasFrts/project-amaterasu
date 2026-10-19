from amaterasu.agent import config
from amaterasu.agent.personas import normalize_vuln_class
from amaterasu.agent.pivots import make_lead


def test_delta_table_boosts_and_demotes():
    assert config.class_priority_delta("xss") > 0
    assert config.class_priority_delta("business-logic") > 0
    assert config.class_priority_delta("request-smuggling") < 0
    assert config.class_priority_delta("sqli") < 0
    assert config.class_priority_delta("totally-unknown-class") == 0.0


def test_make_lead_folds_class_delta():
    lead = make_lead(url="https://x/a", host="x", vuln_class="xss")
    expected = -(config.impact_weight("xss")
                 + config.class_priority_delta(normalize_vuln_class("xss")))
    assert lead.priority == expected


def test_boosted_class_outranks_neutral_class():
    # xss (boosted, nonneg impact) must rank ahead of a neutral unknown class
    seed = {"confidence": 0.0, "rank_boost": 0}
    xss = make_lead(url="u1", host="h", vuln_class="xss", seed=seed)
    neutral = make_lead(url="u2", host="h", vuln_class="totally-unknown", seed=seed)
    assert xss.priority < neutral.priority  # lower = pops first
