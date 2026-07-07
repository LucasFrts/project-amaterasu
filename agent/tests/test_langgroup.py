from amaterasu.agent.blackboard import Apex
from amaterasu.agent.langgroup import canonical_host, group_variants


def test_canonical_host_detects_language_variant():
    hosts = {"stripchat.com", "pt.stripchat.com", "go.stripchat.com"}
    assert canonical_host("pt.stripchat.com", "stripchat.com", hosts) == "stripchat.com"
    assert canonical_host("de.stripchat.com", "stripchat.com", hosts) == "stripchat.com"


def test_canonical_host_rejects_non_language_and_apex_and_deep():
    hosts = {"stripchat.com", "go.stripchat.com", "vr.stripchat.com",
             "a.b.stripchat.com"}
    assert canonical_host("go.stripchat.com", "stripchat.com", hosts) is None   # not a lang
    assert canonical_host("vr.stripchat.com", "stripchat.com", hosts) is None   # not a lang
    assert canonical_host("stripchat.com", "stripchat.com", hosts) is None      # the apex
    assert canonical_host("a.b.stripchat.com", "stripchat.com", hosts) is None  # multi-label


def test_canonical_host_requires_apex_present():
    # If the canonical apex itself isn't a host, don't fold the variant into nothing.
    assert canonical_host("pt.stripchat.com", "stripchat.com", {"pt.stripchat.com"}) is None


def test_group_variants_maps_only_variants():
    hosts = {"stripchat.com", "pt.stripchat.com", "de.stripchat.com",
             "es.stripchat.com", "go.stripchat.com", "docs.stripchat.com"}
    vmap = group_variants(hosts, "stripchat.com")
    assert vmap == {"pt.stripchat.com": "stripchat.com",
                    "de.stripchat.com": "stripchat.com",
                    "es.stripchat.com": "stripchat.com"}
    assert "go.stripchat.com" not in vmap       # not a lang variant
    assert "docs.stripchat.com" not in vmap
    assert "stripchat.com" not in vmap


def test_tag_language_variants_sets_variant_of(tmp_path):
    a = Apex(tmp_path / "stripchat.com")
    for h in ["stripchat.com", "pt.stripchat.com", "de.stripchat.com", "go.stripchat.com"]:
        a.add_subdomain(h, live=True, tech=[])
    vmap = a.tag_language_variants("stripchat.com")
    by_host = {s["host"]: s.get("variant_of") for s in a.state["subdomains"]}
    assert by_host["pt.stripchat.com"] == "stripchat.com"
    assert by_host["de.stripchat.com"] == "stripchat.com"
    assert by_host["stripchat.com"] is None          # canonical stays standalone
    assert by_host["go.stripchat.com"] is None       # not a variant
    assert vmap == {"pt.stripchat.com": "stripchat.com", "de.stripchat.com": "stripchat.com"}
