from amaterasu.agent.cve_match import _version_in_range


def test_less_than_in_and_out():
    assert _version_in_range("2.0.1", "<2.0.13") is True
    assert _version_in_range("2.0.20", "<2.0.13") is False


def test_less_equal_boundary():
    assert _version_in_range("7.1.8", "<=7.1.8") is True
    assert _version_in_range("9.0.0", "<=7.1.8") is False


def test_compound_range():
    assert _version_in_range("1.5", ">=1.0,<2.0") is True
    assert _version_in_range("2.5", ">=1.0,<2.0") is False


def test_bare_version_is_exact():
    assert _version_in_range("3.2", "3.2") is True
    assert _version_in_range("3.3", "3.2") is False


def test_empty_inputs_false():
    assert _version_in_range("1.0", "") is False
    assert _version_in_range("", "<2.0") is False


def test_unparseable_is_false_not_crash():
    assert _version_in_range("abc", "<2.0") is False
    assert _version_in_range("1.0", "garbage~~") is False
