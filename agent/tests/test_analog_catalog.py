from __future__ import annotations
from amaterasu.agent.analog_catalog import resolve_repo


def test_known_product_versioned():
    r = resolve_repo("kibana", "9.5.5")
    assert r == {"org_repo": "elastic/kibana", "ref": "v9.5.5"}


def test_product_specific_tag_template():
    assert resolve_repo("jenkins", "2.414")["ref"] == "jenkins-2.414"


def test_unknown_product_returns_none():
    assert resolve_repo("totally-bespoke-app", "1.0") is None


def test_missing_version_returns_none():
    # precise analog must pin a ref; no version -> cannot resolve precisely
    assert resolve_repo("kibana", None) is None


def test_product_name_normalized():
    assert resolve_repo("Kibana", "9.5.5")["org_repo"] == "elastic/kibana"
