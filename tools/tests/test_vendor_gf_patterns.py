"""Tests for tools/vendor_gf_patterns.py (finding #3 fix-round regression).

Not part of `agent/battery/tests agent/tests` baseline; a standalone check on
the vendoring script that regenerates agent/data/param_patterns.yaml.
"""
from __future__ import annotations

from amaterasu.tools.vendor_gf_patterns import _extract_tokens, merge


def test_short_regex_debris_tokens_are_dropped():
    # "[a-zA-Z]" used to yield the token "zA" -> "*za*", a 2-char glob that
    # (combined with the old param_patterns.py URL fallback) could match
    # almost anything. The length floor alone now kills it.
    assert "za" not in _extract_tokens("[a-zA-Z0-9_]+")
    assert "az" not in _extract_tokens("[a-zA-Z0-9_]+")


def test_protocol_literal_debris_token_is_denylisted():
    # "https?" is common regex boilerplate inside a gf pattern alternation,
    # not a param name, and at 5 chars it survives the length floor alone --
    # it needs the explicit denylist.
    assert "https" not in _extract_tokens("https?://(evil|target)\\.com")


def test_plausible_param_name_token_survives():
    assert "redirect" in _extract_tokens("(redirect|returnto|goto)=")


def test_merge_is_still_additive_with_no_drop():
    existing = {"xss": ["*xss*"]}
    fresh = {"xss": ["*html*"]}
    merged = merge(existing, fresh)
    assert merged["xss"] == ["*xss*", "*html*"]


def test_merge_can_prune_a_bad_existing_pattern():
    # Regression for finding #3: merge() used to be union-only, so a
    # garbage pattern vendored once could never be removed by a later
    # refresh. `drop` lets a reviewed cleanup retire it.
    existing = {"ssrf": ["*target*", "url"]}
    fresh: dict[str, list[str]] = {}
    merged = merge(existing, fresh, drop={"ssrf": {"*target*"}})
    assert merged["ssrf"] == ["url"]


def test_merge_drop_also_blocks_the_pattern_coming_back_from_fresh():
    existing = {"ssrf": ["url"]}
    fresh = {"ssrf": ["*target*"]}
    merged = merge(existing, fresh, drop={"ssrf": {"*target*"}})
    assert merged["ssrf"] == ["url"]
