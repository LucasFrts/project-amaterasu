"""Regression (19% eval, sha 64f95da): auth_hunt's authz filter fired 163 times,
ALL `not_authz_surface`, dropping genuine BAC/IDOR/business-logic surface along with
the payload-fuzz it was built to cut. The dropped set included REST collections
(/api/Users), admin/internal endpoints (/rest/admin/application-configuration,
/internal), account/data actions (/data-export, /rest/wallet/balance) and
business-logic endpoints (/rest/deluxe-membership) — all authz-testable cross-account,
all hard-dropped because their coarse lead class (generic/business-logic/csrf/
info-disclosure) is not in the strict authz token set and the URL carries no numeric
object id.

The fix loosens `authz_eligible` to keep a NON-STATIC server-data endpoint even on a
coarse class, while STILL dropping the original drain: a payload-fuzz injection lead
(sqli/xss/...) and static assets. Budget still caps the number worked; this only
changes WHICH leads compete for the slots.
"""
from amaterasu.agent import auth_hunt as AH


def _item(url, vuln_class, *, param="", source=""):
    return {"url": url, "vuln_class": vuln_class, "param": param, "source": source,
            "auth_level": "authed"}


# ── RED: genuine authz surface that was dropped as not_authz_surface ──────────

def test_rest_collection_is_eligible_even_as_generic():
    # /api/Users — a REST collection (BOLA/IDOR of every user's object). Coarse
    # 'generic' class, no numeric id -> was dropped. Must now be eligible.
    assert AH.authz_eligible(_item("http://127.0.0.1:3005/api/Users", "generic")) is True
    assert AH.authz_eligible(_item("http://127.0.0.1:3005/api/Cards", "generic")) is True


def test_admin_endpoint_is_eligible_even_as_generic():
    # missing-auth BAC surface
    assert AH.authz_eligible(
        _item("http://127.0.0.1:3005/rest/admin/application-configuration", "generic")) is True
    assert AH.authz_eligible(_item("http://127.0.0.1:3005/internal", "info-disclosure")) is True


def test_account_data_action_is_eligible():
    assert AH.authz_eligible(_item("http://127.0.0.1:3005/data-export", "csrf")) is True
    assert AH.authz_eligible(_item("http://127.0.0.1:3005/rest/wallet/balance", "generic")) is True


def test_business_logic_endpoint_is_eligible():
    assert AH.authz_eligible(_item("http://127.0.0.1:3005/rest/deluxe-membership",
                                   "business-logic")) is True


# ── GREEN-preserving: the original drain MUST stay filtered ──────────────────

def test_payload_fuzz_injection_still_filtered():
    # the 68%-on-one-sqli-endpoint drain — proof is the hunt phase's payload craft,
    # not a per-identity diff. Still dropped when there's no object id.
    assert AH.authz_eligible(
        _item("http://127.0.0.1:3005/rest/products/search", "sqli", param="q")) is False
    assert AH.authz_eligible(_item("http://127.0.0.1:3005/search", "xss", param="q")) is False
    assert AH.authz_eligible(
        _item("http://127.0.0.1:3005/rest/products/search", "nosqli", param="q")) is False


def test_static_assets_still_filtered():
    # Reuses endpoint_matrix._STATIC_EXT (the canonical static list; .json is
    # deliberately omitted there because APIs serve JSON — kept consistent here).
    for u in ("http://127.0.0.1:3005/main.js",
              "http://127.0.0.1:3005/styles.css",
              "http://127.0.0.1:3005/assets/public/images/products/apple_juice.jpg",
              "http://127.0.0.1:3005/MaterialIcons-Regular.woff2",
              "http://127.0.0.1:3005/runtime.js",
              "http://127.0.0.1:3005/assets/public/favicon_js.ico"):
        assert AH.authz_eligible(_item(u, "generic")) is False, u


def test_select_worklist_recovers_bac_surface_but_drops_fuzz_and_static():
    items = [
        _item("http://127.0.0.1:3005/api/Users", "generic"),                 # keep (BAC)
        _item("http://127.0.0.1:3005/rest/admin/application-configuration",   # keep (BAC)
              "generic"),
        _item("http://127.0.0.1:3005/rest/products/search", "sqli", param="q"),  # drop (fuzz)
        _item("http://127.0.0.1:3005/main.js", "generic"),                   # drop (static)
    ]
    kept, skipped = AH.select_authz_worklist(items, confirmed=[])
    kept_urls = {it["url"] for it in kept}
    assert "http://127.0.0.1:3005/api/Users" in kept_urls
    assert "http://127.0.0.1:3005/rest/admin/application-configuration" in kept_urls
    skipped_urls = {s["item"]["url"] for s in skipped}
    assert "http://127.0.0.1:3005/rest/products/search" in skipped_urls
    assert "http://127.0.0.1:3005/main.js" in skipped_urls
    assert all(s["reason"] == "not_authz_surface" for s in skipped)
