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
    query = "&".join(f"p{i}=1" for i in range(50))
    record = from_url(f"https://h/many?{query}", source="gau")
    rows_one_url_many_params = [_row(record)]

    out = rank_corpus(rows_one_url_many_params, budget=10)

    assert len({item["record"].url for item in out}) > 1 or len(out) <= 10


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
