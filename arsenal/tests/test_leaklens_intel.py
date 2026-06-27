from amaterasu.arsenal.leaklens_intel import parse_secret_findings


def test_empty_or_blank_input_returns_empty():
    assert parse_secret_findings("") == []
    assert parse_secret_findings("   \n ") == []


def test_non_json_input_returns_empty():
    assert parse_secret_findings("warning: something went wrong") == []


def test_parses_rule_id_and_name():
    raw = """[
      {"RuleID": "np.aws.1", "RuleName": "AWS API Key", "BlobID": "abc"},
      {"RuleID": "np.gh.1", "RuleName": "GitHub PAT", "BlobID": "def"}
    ]"""
    out = parse_secret_findings(raw)
    assert out == [
        {"rule_id": "np.aws.1", "rule_name": "AWS API Key", "validated": False},
        {"rule_id": "np.gh.1", "rule_name": "GitHub PAT", "validated": False},
    ]


def test_validation_status_active_marks_validated():
    raw = """[
      {"RuleID": "np.aws.1", "RuleName": "AWS API Key",
       "validation_result": {"Status": "Active"}},
      {"RuleID": "np.gh.1", "RuleName": "GitHub PAT",
       "validation_result": {"Status": "Inactive"}}
    ]"""
    out = parse_secret_findings(raw)
    assert out[0]["validated"] is True
    assert out[1]["validated"] is False


def test_missing_rule_fields_are_skipped():
    raw = '[{"BlobID": "abc"}, {"RuleID": "np.x.1", "RuleName": "X"}]'
    out = parse_secret_findings(raw)
    assert out == [{"rule_id": "np.x.1", "rule_name": "X", "validated": False}]
