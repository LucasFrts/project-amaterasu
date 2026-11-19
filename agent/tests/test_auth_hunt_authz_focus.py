"""Items 5 + 7: auth_hunt spends its budget on object-scoped / authz surface, not on
re-fuzzing non-authz leads the hunt phase already covered.

- item 7: a non-authz, non-object-scoped lead (a sqli payload-fuzz on a search endpoint)
  is NOT queued into the authz sweep at all.
- item 5: a non-authz lead whose endpoint is ALREADY a confirmed finding is skipped;
  but an AUTHZ-class lead on that same confirmed endpoint (cross-account test) is kept.
"""
from amaterasu.agent import auth_hunt as AH


def _item(url, vuln_class, *, param="", source=""):
    return {"url": url, "vuln_class": vuln_class, "param": param, "source": source,
            "auth_level": "authed"}


# ── authz-eligibility (item 7) ────────────────────────────────────────────────

def test_authz_class_lead_is_eligible():
    assert AH.authz_eligible(_item("https://h.t/rest/products/search", "idor")) is True
    assert AH.authz_eligible(_item("https://h.t/x", "broken-access-control")) is True


def test_object_scoped_lead_is_eligible_even_if_class_is_generic():
    # numeric id segment -> object-scoped by crawl.is_object_scoped (generic, no
    # juice-shop endpoint list)
    assert AH.authz_eligible(_item("https://h.t/api/Users/1", "info-disclosure")) is True
    # ref-looking query param
    assert AH.authz_eligible(_item("https://h.t/api/get?id=5", "xss", param="id")) is True


def test_replay_sourced_lead_is_always_eligible():
    assert AH.authz_eligible(_item("https://h.t/rest/basket/1", "idor",
                                   source="replay")) is True


def test_non_authz_non_object_scoped_lead_is_not_eligible():
    # /rest/products/search?q=... sqli — the dominant auth_hunt drain. No object ref,
    # non-authz class -> payload fuzzing is the hunt phase's job, not auth_hunt's.
    assert AH.authz_eligible(_item("https://h.t/rest/products/search", "sqli",
                                   param="q")) is False
    assert AH.authz_eligible(_item("https://h.t/search", "xss", param="q")) is False


# ── select_authz_worklist: items 5 + 7 together ───────────────────────────────

def test_select_drops_non_authz_non_object_lead_item7():
    items = [_item("https://h.t/rest/products/search", "sqli", param="q")]
    kept, skipped = AH.select_authz_worklist(items, confirmed=[])
    assert kept == []
    assert len(skipped) == 1
    assert skipped[0]["reason"] == "not_authz_surface"


def test_select_drops_confirmed_nonauthz_endpoint_item5():
    # object-scoped (so item-7-eligible) BUT non-authz AND already confirmed -> skip
    confirmed = [{"vuln_class": "sqli", "url": "https://h.t/api/Users/1"}]
    items = [_item("https://h.t/api/Users/1", "sqli", param="1")]
    kept, skipped = AH.select_authz_worklist(items, confirmed=confirmed)
    assert kept == []
    assert skipped[0]["reason"] == "confirmed_nonauthz"


def test_select_keeps_authz_lead_on_confirmed_endpoint_item5():
    # SAME confirmed endpoint, but an IDOR (authz) lead from a different identity is
    # a legitimate cross-account test -> KEPT.
    confirmed = [{"vuln_class": "sqli", "url": "https://h.t/api/Users/1"}]
    items = [_item("https://h.t/api/Users/1", "idor", param="1")]
    kept, skipped = AH.select_authz_worklist(items, confirmed=confirmed)
    assert len(kept) == 1
    assert skipped == []


def test_select_keeps_fresh_authz_surface():
    items = [_item("https://h.t/rest/basket/1", "idor", source="replay"),
             _item("https://h.t/api/orders/8", "idor")]
    kept, skipped = AH.select_authz_worklist(items, confirmed=[])
    assert len(kept) == 2
    assert skipped == []
