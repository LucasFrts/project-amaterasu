from amaterasu.rag.build import build_parser


def test_parser_ingest_defaults():
    args = build_parser().parse_args(["ingest"])
    assert args.command == "ingest"
    assert args.limit is None


def test_parser_query_with_filters():
    args = build_parser().parse_args(
        ["query", "blind ssrf", "--impact", "rce", "--k", "5", "--min-year", "2024"])
    assert args.command == "query"
    assert args.text == "blind ssrf"
    assert args.impact == "rce"
    assert args.k == 5
    assert args.min_year == 2024


def test_parser_tag_only_and_reindex():
    assert build_parser().parse_args(["tag-only"]).command == "tag-only"
    assert build_parser().parse_args(["reindex"]).command == "reindex"
