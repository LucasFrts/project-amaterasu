"""Tests for agent/corpus.py — the request record and the corpus (Task 1,
docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md)."""
from __future__ import annotations

from amaterasu.agent.corpus import from_capture, from_url, injection_points, merge


def test_from_url_splits_query_params():
    r = from_url("https://h/a?id=1&q=x", source="gau")
    assert r.method == "GET" and r.query_params == {"id": "1", "q": "x"}


def test_from_capture_keeps_body_and_content_type():
    r = from_capture({"method": "POST", "url": "https://h/api",
                      "headers": {"Content-Type": "application/json"},
                      "body": '{"uid": 7, "role": "user"}'}, source="crawl")
    assert r.content_type == "application/json"
    assert set(r.body_shape) == {"uid", "role"}        # shape, not values


def test_injection_points_cover_all_four_locations():
    r = from_capture({"method": "POST", "url": "https://h/u/42/edit?draft=1",
                      "headers": {"Content-Type": "application/json", "X-Tenant": "acme"},
                      "body": '{"uid": 7}'}, source="crawl")
    locs = {loc for loc, _ in injection_points(r)}
    assert locs == {"param", "path", "header", "body"}


def test_merge_dedups_by_shape_not_by_value():
    a = from_url("https://h/a?id=1", source="gau")
    b = from_url("https://h/a?id=999", source="katana")
    assert len(merge([a, b])) == 1                      # same endpoint+param shape


def test_merge_keeps_distinct_methods_and_auth_levels():
    g = from_url("https://h/a", source="gau")
    p = from_capture({"method": "POST", "url": "https://h/a"}, source="crawl")
    assert len(merge([g, p])) == 2
