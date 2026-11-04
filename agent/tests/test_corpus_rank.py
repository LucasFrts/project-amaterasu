"""Tests for agent/corpus_rank.py — assembling the ranked corpus (Task 5,
docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md)."""
from __future__ import annotations

from amaterasu.agent.corpus import from_capture, from_url
from amaterasu.agent.corpus_rank import rank_corpus


def _row(record, *, live=True, param_echo=False):
    return {
        "record": record,
        "live": live,
        "status": 200 if live else None,
        "len": 100 if live else None,
        "baseline_status": 200 if live else None,
        "baseline_len": 90 if live else None,
        "param_echo": param_echo,
        "refused": None,
    }


def test_live_param_echo_outranks_a_live_plain_endpoint():
    # Same bucket (open-redirect), same param name -> tier/rank_key tie;
    # param_echo must be the tiebreaker that decides who ranks first.
    echo_record = from_url("https://h/a?redirect_uri=1", source="gau")
    plain_record = from_url("https://h/b?redirect_uri=1", source="gau")
    row_echo = _row(echo_record, param_echo=True)
    row_plain = _row(plain_record, param_echo=False)

    out = rank_corpus([row_echo, row_plain], budget=10)

    assert out[0]["record"] is row_echo["record"]


def test_dead_rows_are_dropped_entirely():
    row_dead = _row(from_url("https://h/dead?id=1", source="gau"), live=False)

    assert rank_corpus([row_dead], budget=10) == []


# --- R4(b): an inconclusive record (400/429/5xx) stays in the corpus -------

def test_inconclusive_row_is_not_dropped_like_a_dead_one():
    row_inconclusive = _row(from_url("https://h/x?id=1", source="gau"), live=False)
    row_inconclusive["verdict"] = "inconclusive"

    out = rank_corpus([row_inconclusive], budget=10)
    assert out != []
    assert out[0]["record"] is row_inconclusive["record"]


def test_inconclusive_row_ranks_below_a_confirmed_live_one_in_the_same_bucket():
    live_record = from_url("https://h/a?id=1", source="gau")
    inconclusive_record = from_url("https://h/b?id=1", source="gau")
    row_live = _row(live_record, live=True)
    row_inconclusive = _row(inconclusive_record, live=False)
    row_inconclusive["verdict"] = "inconclusive"

    out = rank_corpus([row_inconclusive, row_live], budget=10)
    live_idx = next(i for i, item in enumerate(out) if item["record"] is live_record)
    inconclusive_idx = next(i for i, item in enumerate(out) if item["record"] is inconclusive_record)
    assert live_idx < inconclusive_idx


def test_unbucketed_params_keep_a_share_of_the_budget():
    bucketed_names = ["id", "redirect_uri", "url", "file", "user_id", "q"]
    rows = []
    for i in range(100):
        name = bucketed_names[i % len(bucketed_names)]
        record = from_url(f"https://h/bucketed{i}?{name}=1", source="gau")
        rows.append(_row(record))
    for i in range(100):
        # http (not https) + no "s"/"q"/"id"/"url"/"src"/"file"/"msg"/"search"
        # substring anywhere in the URL: several bucket patterns are bare
        # literals (e.g. "s", "q") that `classify`'s URL-substring fallback
        # would otherwise match incidentally, defeating the point of this test.
        record = from_url(f"http://h/u{i}?zzxx{i}=1", source="gau")
        rows.append(_row(record))

    out = rank_corpus(rows, budget=20, tail_fraction=0.15)

    assert sum(1 for item in out if item["vuln_class"] == "generic") >= 3


def test_unbucketed_params_keep_a_share_of_the_budget_on_https_urls():
    # Regression for findings #1/#2/#6/#7: the old URL-substring fallback
    # matched bare 1-2 char literals ("s" in xss, "id" inside "https"/path
    # words, ...) against the WHOLE url on every https:// request, so the
    # generic pool was always empty in production even though the sibling
    # test above (http://, carefully avoiding incidental substrings) stayed
    # green. This test deliberately uses plain https:// URLs with ordinary
    # unrecognized param names -- no special-casing to dodge the old bug.
    bucketed_names = ["id", "redirect_uri", "url", "file", "user_id", "q"]
    rows = []
    for i in range(100):
        name = bucketed_names[i % len(bucketed_names)]
        record = from_url(f"https://app.example.com/bucketed{i}?{name}=1", source="gau")
        rows.append(_row(record))
    for i in range(100):
        record = from_url(f"https://app.example.com/widgets/{i}?zzxx{i}=1", source="gau")
        rows.append(_row(record))

    out = rank_corpus(rows, budget=20, tail_fraction=0.15)

    assert sum(1 for item in out if item["vuln_class"] == "generic") >= 3


def test_one_endpoint_cannot_consume_the_whole_budget():
    # Regression for findings #2/#6/#8/#13: the old assertion
    # (`len({urls}) > 1 or len(out) <= budget`) is a tautology on a
    # single-url input at budget=10 -- `len(out) <= 10` holds by construction
    # of the budget alone, so deleting `_round_robin_select`'s entire fairness
    # loop (`return pool[:n]`) still passed. Use several single-param urls
    # alongside the many-param one, with no `or` escape clause: a correct
    # round-robin must visit every url before giving the many-param one a
    # second item.
    many_query = "&".join(f"zzxx{i}=1" for i in range(50))
    many_record = from_url(f"https://h/many?{many_query}", source="gau")
    rows = [_row(many_record)]
    for i in range(4):
        single_record = from_url(f"https://h/single{i}?zzyy{i}=1", source="gau")
        rows.append(_row(single_record))

    out = rank_corpus(rows, budget=5)

    assert len({item["record"].url for item in out}) == 5


def test_ranking_is_deterministic_across_runs():
    rows = []
    bucketed_names = ["id", "redirect_uri", "url", "file", "user_id", "q"]
    for i in range(30):
        name = bucketed_names[i % len(bucketed_names)]
        record = from_url(f"https://h/e{i}?{name}=1", source="gau")
        rows.append(_row(record, param_echo=(i % 3 == 0)))
    for i in range(30):
        record = from_url(f"http://h/g{i}?zzxx{i}=1", source="gau")
        rows.append(_row(record))

    assert rank_corpus(rows, budget=50) == rank_corpus(rows, budget=50)


def test_why_string_does_not_duplicate_the_word_param():
    # Regression for finding #9: _why used to render "... match on param
    # param 'name'" whenever inject_at == "param" (the common case),
    # because it interpolated inject_at next to the literal word "param".
    record = from_url("https://h/a?redirect_uri=1", source="gau")
    out = rank_corpus([_row(record)], budget=10)
    assert "param param" not in out[0]["why"]


def test_sibling_param_name_does_not_relabel_an_unrelated_param_via_url():
    # Regression for finding #8/#9: a sibling query param's name used to
    # leak through the URL-substring fallback and outrank/relabel a
    # DIFFERENT param's own, correct name match on the same request.
    record = from_url(
        "https://app.target.com/account/profile?next=/a&utm_source=c",
        source="gau",
    )
    out = rank_corpus([_row(record)], budget=10)
    next_item = next(item for item in out if item["param"] == "next")
    assert next_item["vuln_class"] == "open-redirect"


def test_tier_outranks_param_echo_across_different_classes():
    # Regression for findings #3/#12: the priority tuple used to be
    # (param_echo, rank_key, idx) with no `tier` component at all, so one
    # echoed query param outranked a non-echoed param on a LOWER-tier (more
    # senior, per BUCKETS order) bucket on a different record -- exactly
    # finding #3's own example: an echoed idor hit (tier 6) outranking a
    # plain ssrf hit (tier 2). `tier` must come first: the echo signal is
    # only a tiebreak within the same bucket, never a way to jump buckets.
    echoed_idor_record = from_url("https://h/order?user_id=1", source="gau")  # idor, tier 6
    plain_ssrf_record = from_url("https://h/fetch?url=1", source="gau")       # ssrf, tier 2
    rows = [
        _row(echoed_idor_record, param_echo=True),
        _row(plain_ssrf_record, param_echo=False),
    ]

    out = rank_corpus(rows, budget=10)

    assert out[0]["vuln_class"] == "ssrf"
    assert out[0]["record"] is plain_ssrf_record


def test_tail_reservation_survives_downstream_truncation():
    # Regression for finding #10: appending the generic tail AFTER every
    # classified item means it lands past the battery executor's own
    # DEFAULT_MAX_SCENARIOS=100 send cap whenever the classified pool is
    # large -- spec sec 1.5's reservation ("sampled, never dropped
    # wholesale") then never reaches any actual traffic, only the returned
    # list. A generic item must appear within a further, smaller prefix of
    # the output (simulating that downstream cap), not just somewhere in the
    # full budget-sized list.
    rows = []
    for i in range(1200):
        record = from_url(f"https://h/bucketed{i}?user_id=1", source="gau")
        rows.append(_row(record))
    for i in range(60):
        record = from_url(f"https://h/widgets/{i}?zzxx{i}=1", source="gau")
        rows.append(_row(record))

    out = rank_corpus(rows, budget=1200, tail_fraction=0.15)

    first_hundred = out[:100]
    assert any(item["vuln_class"] == "generic" for item in first_hundred)


def test_body_and_header_injection_points_survive_ranking():
    record = from_capture(
        {
            "method": "POST",
            "url": "https://h/u/42/edit?draft=1",
            "headers": {"Content-Type": "application/json", "X-Tenant": "acme"},
            "body": '{"uid": 7}',
        },
        source="crawl",
    )
    row_json_post = _row(record)

    out = rank_corpus([row_json_post], budget=50)

    locs = {item["inject_at"] for item in out}
    assert "body" in locs


def test_synthesized_host_header_points_are_not_classified_by_param_name():
    """`classify` keys purely on the point's NAME, ignoring `inject_at`, so the
    synthesized host-header probe points used to be relabeled by coincidence:
    `Host` contains "host" -> ssrf (tier 2), `X-Forwarded-Host` -> open-redirect
    (tier 4). Both are wrong and actively harmful -- a host-header-injection
    point is not an ssrf param, and an ssrf `class_profile` template would then
    bind to it and fire ssrf payloads into a request header.

    No BUCKETS entry covers host-header-injection, so these points belong in the
    generic tail (sampled, never dropped wholesale) -- not in a borrowed bucket.
    """
    record = from_url("https://h/order", source="gau")
    out = rank_corpus([_row(record)], budget=10)
    header_items = [i for i in out if i["inject_at"] == "header"]
    assert header_items, "synthesized header points must reach the ranked corpus"
    for item in header_items:
        assert item["vuln_class"] == "generic", (
            f"{item['param']!r} was relabeled {item['vuln_class']!r} by its name"
        )


def test_a_real_param_still_outranks_the_synthesized_header_tail():
    record = from_url("https://h/fetch?url=1", source="gau")
    out = rank_corpus([_row(record)], budget=10)
    assert out[0]["inject_at"] == "param"
    assert out[0]["vuln_class"] == "ssrf"
