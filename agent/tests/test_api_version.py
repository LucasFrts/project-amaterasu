"""2026-09-01 stripchat run: 18 of 40 hunt leads pointed at `/api/front/v1/...`
while the mined catalog holds only 3 `/v1/` paths — the live API is v2/v3/v4. Those
leads 404 before any payload is sent, which is most of the 32 verdicts that recorded
surface_reached=False. The mined catalog already knows the real version, so correct
the guess deterministically instead of spending a hunt to discover it 404s."""
from amaterasu.agent.api_version import canonicalize_api_version

CAT = {"/api/front/v2/users/{id}/profile", "/api/front/v3/config/initial-dynamic",
       "/api/front/v4/models", "/api/front/v1/streams/{id}/private"}


def test_a_guessed_version_is_rewritten_to_the_one_the_catalog_has():
    assert canonicalize_api_version("/api/front/v1/users/{id}/profile", CAT) == \
        "/api/front/v2/users/{id}/profile"


def test_a_path_already_in_the_catalog_is_untouched():
    for p in CAT:
        assert canonicalize_api_version(p, CAT) == p


def test_a_path_with_no_catalog_sibling_is_left_alone():
    p = "/api/front/v1/totally/unknown"
    assert canonicalize_api_version(p, CAT) == p


def test_highest_version_wins_when_several_siblings_exist():
    cat = {"/api/front/v2/tip", "/api/front/v4/tip"}
    assert canonicalize_api_version("/api/front/v1/tip", cat) == "/api/front/v4/tip"


def test_versionless_path_is_left_alone():
    assert canonicalize_api_version("/robots.txt", CAT) == "/robots.txt"


def test_empty_catalog_is_a_no_op():
    p = "/api/front/v1/tip"
    assert canonicalize_api_version(p, set()) == p


def test_full_url_keeps_scheme_host_and_query():
    u = "https://stripchat.com/api/front/v1/users/{id}/profile?uniq=x"
    assert canonicalize_api_version(u, CAT) == \
        "https://stripchat.com/api/front/v2/users/{id}/profile?uniq=x"


def test_only_the_version_segment_is_rewritten():
    """A path segment that merely looks like a version elsewhere must not move."""
    cat = {"/api/front/v2/v1/thing"}
    assert canonicalize_api_version("/api/front/v1/v1/thing", cat) == "/api/front/v2/v1/thing"


# The mined catalog stores paths WITHOUT the API mount prefix ("/v2/users/{id}/profile",
# "/models"), while leads carry it ("/api/front/v1/..."), and placeholder names differ
# between the two ({id} vs {target_id}). Match on the resource suffix, not the prefix.
REAL = {"/v2/users/{id}/profile", "/models", "/v3/config/initial-dynamic", "/affiliates"}


def test_matches_across_the_api_mount_prefix():
    assert canonicalize_api_version("https://x/api/front/v1/users/{target_id}/profile", REAL) == \
        "https://x/api/front/v2/users/{target_id}/profile"


def test_placeholder_names_do_not_block_the_match():
    assert canonicalize_api_version("/api/front/v1/users/{uid}/profile", REAL) == \
        "/api/front/v2/users/{uid}/profile"


def test_a_versionless_catalog_route_drops_the_invented_version():
    """`/api/front/models` is what the app actually calls; the hunter's invented
    `/api/front/v1/models` 404s."""
    assert canonicalize_api_version("https://x/api/front/v1/models", REAL) == \
        "https://x/api/front/models"


def test_unknown_resource_is_still_left_alone():
    assert canonicalize_api_version("/api/front/v1/tip", REAL) == "/api/front/v1/tip"


def test_versionless_wins_regardless_of_catalog_iteration_order():
    """Order-independence: a set iterates arbitrarily, so the choice must not depend
    on whether the versionless route was seen before or after a versioned one."""
    for cat in ({"/v4/models", "/models"}, {"/models", "/v4/models"}):
        for _ in range(5):
            assert canonicalize_api_version("/api/front/v1/models", set(cat)) == \
                "/api/front/models"
