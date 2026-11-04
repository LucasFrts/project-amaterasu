"""Tests for agent/corpus.py — the request record and the corpus (Task 1,
docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md).

Fix-round coverage: each test below is named for the specific break it
catches (mutation that would make it fail), per the four-reviewer fix-round
findings on this task."""
from __future__ import annotations

from amaterasu.agent.corpus import (AUTH_AUTHED, AUTH_UNAUTH,
                                    from_capture, from_url, injection_points,
                                    merge, record_key)


def test_from_url_splits_query_params():
    r = from_url("https://h/a?id=1&q=x", source="gau")
    assert r.method == "GET" and r.query_params == {"id": "1", "q": "x"}


def test_from_capture_keeps_body_shape_not_values():
    # Finding #6: pin that body_shape holds TYPE NAMES, never the captured
    # value — a mutation that stored {k: v} instead of {k: type(v).__name__}
    # must turn this red.
    r = from_capture({"method": "POST", "url": "https://h/api",
                      "headers": {"Content-Type": "application/json"},
                      "body": '{"uid": 7, "role": "admin-secret"}'}, source="crawl")
    assert r.content_type == "application/json"
    assert r.body_shape == {"uid": "int", "role": "str"}
    assert "admin-secret" not in r.body_shape.values()
    assert 7 not in r.body_shape.values()


def test_nested_json_body_gets_dotted_paths():
    # Finding #15: a nested field must be individually addressable, not
    # lost under its parent's shallow type ("dict").
    r = from_capture({"method": "POST", "url": "https://h/api",
                      "headers": {"Content-Type": "application/json"},
                      "body": '{"user": {"id": 7, "name": "x"}, "role": "a"}'},
                     source="crawl")
    assert r.body_shape == {"user.id": "int", "user.name": "str", "role": "str"}


def test_form_urlencoded_body_gets_injection_points():
    # Finding #5/#15: the most common POST body shape on the web must not
    # silently leave the corpus with zero body injection points.
    r = from_capture({"method": "POST", "url": "https://h/login",
                      "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                      "body": "user=admin&q=x"}, source="crawl")
    assert r.body_shape == {"user": "str", "q": "str"}
    assert ("body", "user") in injection_points(r)


def test_multipart_body_gets_field_name_injection_points():
    r = from_capture({"method": "POST", "url": "https://h/upload",
                      "headers": {"Content-Type": "multipart/form-data; boundary=x"},
                      "body": '--x\r\nContent-Disposition: form-data; name="avatar"\r\n\r\n--x--'},
                     source="crawl")
    assert r.body_shape == {"avatar": "str"}


def test_xml_body_gets_element_name_injection_points():
    r = from_capture({"method": "POST", "url": "https://h/soap",
                      "headers": {"Content-Type": "application/xml"},
                      "body": "<root><user>x</user></root>"}, source="crawl")
    assert r.body_shape == {"root": "str", "user": "str"}


def test_json_array_body_takes_the_shape_of_its_first_element():
    r = from_capture({"method": "POST", "url": "https://h/batch",
                      "headers": {"Content-Type": "application/json"},
                      "body": '[{"a": 1}]'}, source="crawl")
    assert r.body_shape == {"a": "int"}


def test_injection_points_cover_all_four_locations():
    r = from_capture({"method": "POST", "url": "https://h/u/42/edit?draft=1",
                      "headers": {"Content-Type": "application/json", "X-Tenant": "acme"},
                      "body": '{"uid": 7}'}, source="crawl")
    locs = {loc for loc, _ in injection_points(r)}
    assert locs == {"param", "path", "header", "body"}


def test_path_id_segment_is_addressable_positionally():
    # Finding #1/#13/#20: a path point must name a concrete, addressable
    # segment (not the bare, collidable "{id}" this module used before).
    r = from_capture({"url": "https://h/u/42/edit"}, source="crawl")
    assert r.path_params == {"path:2": "42"}
    assert ("path", "path:2") in injection_points(r)


def test_path_id_segments_collapse_across_types_like_crawl_does():
    # Finding #2/#17: digits, UUID and a long hex token must all normalize
    # to the SAME record_key (agent/crawl.py's rule, not a diverging local
    # one) — this is the dedup promise the probe/battery budget rests on.
    numeric = from_url("https://h/files/42/view", source="gau")
    uuid = from_url("https://h/files/550e8400-e29b-41d4-a716-446655440000/view", source="gau")
    hexlong = from_url("https://h/files/9f8a7b6c5d4e3f2a/view", source="gau")
    assert record_key(numeric) == record_key(uuid) == record_key(hexlong)
    assert len(merge([numeric, uuid, hexlong])) == 1


def test_merge_dedups_by_shape_not_by_value():
    a = from_url("https://h/a?id=1", source="gau")
    b = from_url("https://h/a?id=999", source="katana")
    assert len(merge([a, b])) == 1                      # same endpoint+param shape


def test_merge_keeps_distinct_methods_and_auth_levels():
    g = from_url("https://h/a", source="gau")
    p = from_capture({"method": "POST", "url": "https://h/a"}, source="crawl")
    assert len(merge([g, p])) == 2
    authed = from_capture({"url": "https://h/a", "headers": {"Cookie": "s=1"}}, source="crawl")
    unauth = from_url("https://h/a", source="gau")
    assert len(merge([authed, unauth])) == 2


def test_merge_prefers_the_richer_capture_over_a_bare_archive_url():
    # Finding #3/#19: the information-poor archive hit must never evict the
    # rich capture's headers/body on a key collision, in EITHER harvest
    # order.
    bare = from_url("https://h/api/me", source="gau")
    # No body: a body-shape difference is a genuinely different injection
    # surface by this module's own dedup design (a different `record_key`
    # on purpose) — this test isolates the harvest-order bug itself, a pure
    # header difference on an otherwise identical GET, which shares a key
    # either way and must not lose the capture's headers to "first wins".
    rich = from_capture({"url": "https://h/api/me", "headers": {"X-Tenant": "a"}},
                        source="crawl")
    for order in ([bare, rich], [rich, bare]):
        out = merge(order)
        assert len(out) == 1
        assert "X-Tenant" in out[0].headers


def test_merge_unions_headers_instead_of_dropping_the_non_winning_record():
    a = from_capture({"url": "https://h/a", "headers": {"X-Tenant": "t"}}, source="crawl")
    b = from_capture({"url": "https://h/a", "headers": {"X-Region": "r"}}, source="crawl")
    out = merge([a, b])
    assert len(out) == 1
    assert {"X-Tenant", "X-Region"} <= set(out[0].headers)


def test_credential_and_host_headers_never_stored():
    # Finding #4/#7/#9/#12: a live session credential (and an unaudited
    # destination override) must never survive into the record, in NAME
    # or VALUE.
    r = from_capture({"url": "https://h/me",
                      "headers": {"Cookie": "session=abc123secret",
                                 "Authorization": "Bearer eyJsecret",
                                 "Host": "evil.test"}},
                     source="crawl")
    assert "Cookie" not in r.headers and "Authorization" not in r.headers
    assert "Host" not in r.headers
    serialized = str(r)
    assert "abc123secret" not in serialized and "eyJsecret" not in serialized
    assert "evil.test" not in serialized


def test_method_override_header_is_refused_not_silently_stripped():
    # Finding #12: a tampered capture (wire method != record.method) must
    # be refused outright, mirroring agent/replay.py:probe_many.
    assert from_capture({"method": "GET", "url": "https://h/u/42",
                         "headers": {"X-HTTP-Method-Override": "DELETE"}},
                        source="crawl") is None


def test_injection_points_exclude_credential_and_transport_headers():
    # Finding #8/#14/#16: Cookie/Authorization/hop-by-hop/negotiation
    # headers must never be offered as an injection point (mutating
    # Authorization manufactures a fake auth-bypass signal; mutating
    # Accept-Encoding is pure flood with no app-level surface).
    r = from_capture({"url": "https://h/me",
                      "headers": {"Cookie": "s=1", "Authorization": "b",
                                 "Connection": "keep-alive", "Accept-Encoding": "gzip",
                                 "X-Tenant": "acme"}},
                     source="crawl")
    names = {name.lower() for loc, name in injection_points(r) if loc == "header"}
    # "host" is still present — but only as a SYNTHESIZED probe point, never
    # as the captured value (pinned separately below).
    assert names == {"x-tenant", "x-forwarded-host", "host"}


def test_host_header_never_captured_but_still_synthesized_as_a_point():
    # Finding #9/#16: Host is never STORED from a capture, but the
    # synthesized host-header-injection probe must still exist.
    r = from_capture({"url": "https://h/me", "headers": {"Host": "evil.test"}}, source="crawl")
    assert "Host" not in r.headers
    assert ("header", "Host") in injection_points(r)


def test_header_points_are_capped_so_one_capture_cannot_dominate_a_budget():
    headers = {f"X-Custom-{i}": "v" for i in range(20)}
    r = from_capture({"url": "https://h/a", "headers": headers}, source="crawl")
    header_points = [p for p in injection_points(r) if p[0] == "header"]
    from amaterasu.agent.corpus import MAX_HEADER_POINTS_PER_RECORD
    assert len(header_points) <= MAX_HEADER_POINTS_PER_RECORD


def test_auth_level_is_derived_from_evidence_not_defaulted():
    # Finding #10/#18: a crawl capture with no explicit auth_level key must
    # never be silently relabeled "unauthenticated" when it carried a
    # session credential; an explicit legacy "unauth" must also normalize.
    authed_no_explicit_key = from_capture({"url": "https://h/me",
                                           "headers": {"Cookie": "session=x"}},
                                          source="crawl")
    assert authed_no_explicit_key.auth_level == AUTH_AUTHED

    truly_anon = from_capture({"url": "https://h/public"}, source="crawl")
    assert truly_anon.auth_level == AUTH_UNAUTH

    legacy_spelling = from_capture({"url": "https://h/x", "auth_level": "unauth"}, source="crawl")
    assert legacy_spelling.auth_level == AUTH_UNAUTH

    explicit_authed = from_capture({"url": "https://h/x", "auth_level": "authed"}, source="crawl")
    assert explicit_authed.auth_level == AUTH_AUTHED


def test_malformed_input_is_refused_not_raised_and_good_records_survive():
    # Finding #11: a hostile/malformed line from an attacker-plantable
    # source must never abort the whole batch.
    urls = ["https://h/a?x=1", "https://h]/x", "http://[1.2.3.4]/x", "https://h/b?y=2"]
    records = [from_url(u, source="gau") for u in urls]
    out = merge(records)
    assert {r.url for r in out} == {"https://h/a", "https://h/b"}

    bad_captures = [
        {"url": None},
        {"url": "https://h/a", "headers": "Cookie: x"},
        {"url": "https://h/a", "headers": {1: "x"}},
        "not-a-dict",
    ]
    assert all(from_capture(c, source="crawl") is None for c in bad_captures)


def test_merge_tolerates_none_entries_and_counts_them():
    good = from_url("https://h/a", source="gau")
    stats: dict = {}
    out = merge([good, None, None], stats=stats)
    assert out == [good]
    assert stats["skipped"] == 2


# test_build_body_skeleton_rebuilds_nested_structure_with_filler_values
# removed with build_body_skeleton/skeleton_value (R8, request-corpus-
# pipeline plan, KILL) -- zero callers reachable from run()/the CLI; see
# the deferral note in agent/corpus.py.

def test_no_unreachable_capture_helpers():
    """R8: `build_body_skeleton`/`skeleton_value` were feature-complete,
    their own tests, zero callers reachable from `run()`/the CLI -- deleted
    rather than wired (the `inject_at: body` consumer they existed for is
    structurally unreachable while the corpus build runs before
    crawl/auth_hunt/replay ever capture a body). Pinned here so a future
    change doesn't quietly re-add them without a caller."""
    import amaterasu.agent.corpus as corpus_mod
    assert not hasattr(corpus_mod, "build_body_skeleton")
    assert not hasattr(corpus_mod, "skeleton_value")


def test_harvested_url_still_offers_the_synthesized_host_header_points():
    """A bare harvested URL (katana/gau/waybackurls/ffuf) carries no captured
    headers, no query params, no body -- so if the synthesized Host /
    X-Forwarded-Host probe points are withheld from it, `injection_points`
    returns NOTHING and the record contributes zero candidates to
    `rank_corpus`. That is what starved the 2026-11-04 juice-shop benchmark:
    6 harvested, 6 probed, 6 live, `ranked=0`, `by_bucket={}` -- the battery
    ran with an empty corpus and the whole `corpus` subsystem read ERROR.

    The host-header-injection probe needs no captured value (both points are
    probe-time placeholders), so `captured` is irrelevant to offering them --
    exactly as this function's own docstring already states ("always offered
    (synthesized), even for a bare archive URL with no captured headers at
    all").
    """
    r = from_url("http://localhost:3003/main.js", source="katana")
    assert r.captured is False
    points = injection_points(r)
    assert ("header", "Host") in points
    assert ("header", "X-Forwarded-Host") in points


def test_harvested_url_with_params_keeps_params_ahead_of_synthesized_headers():
    # The synthesized tail must not displace the real param surface.
    r = from_url("http://localhost:3003/rest/products/search?q=apple", source="katana")
    points = injection_points(r)
    assert points[0] == ("param", "q")
    assert ("header", "Host") in points
