"""Tests for agent.param_patterns — class bucketing is a priority ordering,
never a filter (spec sec 1.5, plan Task 3)."""
from __future__ import annotations

from amaterasu.agent.param_patterns import BUCKETS, classify, load_patterns, rank_key


def test_known_param_names_bucket_to_their_class():
    assert "open-redirect" in classify("redirect_uri")
    assert "ssrf" in classify("url")
    assert "lfi" in classify("file")
    assert "idor" in classify("user_id")


def test_unknown_param_returns_no_bucket_but_is_not_rejected():
    assert classify("zq7") == []          # unbucketed, NOT filtered out


def test_unknown_param_stays_unbucketed_against_a_real_https_url():
    # Regression for finding #1/#4/#5/#7: the old URL-substring fallback
    # matched bare 1-2 char pattern literals ("s", "q", "id", ...) against
    # the WHOLE url including scheme+host, so every param on an https://
    # target classified regardless of its name. This is the exact call
    # shape corpus_rank._expand uses (classify(param, url=record.url)).
    assert classify("zq7", url="https://api.example.com/v1/items") == []
    assert classify("zq7", url="https://shop.example.com/videos/list") == []


def test_rank_key_orders_known_above_unknown_deterministically():
    ks = sorted(["zq7", "redirect_uri", "id"], key=lambda p: rank_key(p))
    assert ks[0] == "redirect_uri" and ks[-1] == "zq7"


def test_rank_key_orders_known_above_unknown_with_url_kwarg():
    # Same regression as above, pinned at rank_key (the other call corpus_rank
    # makes) rather than classify, with the url= kwarg every production
    # caller actually passes.
    url = "https://api.example.com/v1/items"
    ks = sorted(["zq7", "redirect_uri", "id"], key=lambda p: rank_key(p, url=url))
    assert ks[0] == "redirect_uri" and ks[-1] == "zq7"


def test_sibling_param_name_in_query_string_does_not_leak_onto_this_param():
    # Regression for finding #8: the old fallback matched against the full
    # URL including the query string, so one param's name (utm_source)
    # classified an unrelated sibling param (next) via an incidental
    # substring hit on "*source*" -- ssrf had no business showing up for
    # "next" at all, and it used to outrank next's own correct
    # open-redirect name match outright.
    url = "https://app.target.com/account/profile?next=/a&utm_source=c"
    buckets = classify("next", url=url)
    assert buckets[0] == "open-redirect"
    assert "ssrf" not in buckets


def test_host_name_collision_does_not_classify_an_unrelated_param():
    # Regression for finding #1: "ssrf" bucket has a bare "*target*"
    # pattern; the old fallback matched it against the whole URL, so the
    # literal host "target.com" classified every param on the request.
    url = "https://target.com/api/v1/widget?wombat=2"
    assert classify("wombat", url=url) == []


def test_name_match_outranks_a_path_coincidence_on_the_same_bucket():
    # Regression for finding #1/#4/#5: "download" contains "load" (an lfi
    # path literal) as a word-boundary hit, which used to taint url= with
    # lfi even though it only ever matched ssrf's "url" pattern by name.
    url = "https://shop.example.com/products/download?x=1"
    assert classify("url", url=url)[0] == "ssrf"


def test_patterns_load_from_the_tracked_yaml_not_a_vendored_corpus():
    pats = load_patterns()
    assert set(pats) <= set(BUCKETS) and all(pats.values())
    # Pin a concrete, specific expectation (not just "non-empty") so a
    # bucketing regression that still produces *some* patterns is caught.
    assert "redirect_uri" in pats.get("open-redirect", [])
    assert "url" in pats.get("ssrf", [])
