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


def test_rank_key_orders_known_above_unknown_deterministically():
    ks = sorted(["zq7", "redirect_uri", "id"], key=lambda p: rank_key(p))
    assert ks[0] == "redirect_uri" and ks[-1] == "zq7"


def test_patterns_load_from_the_tracked_yaml_not_a_vendored_corpus():
    pats = load_patterns()
    assert set(pats) <= set(BUCKETS) and all(pats.values())
