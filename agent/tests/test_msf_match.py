from amaterasu.agent.msf_match import parse_msf_search, classify, lookup, annotate

_SEARCH_OUTPUT = """
Matching Modules
================

   #   Name                                        Disclosure Date  Rank       Check  Description
   -   ----                                        ----------------  ----       -----  -----------
   0   exploit/multi/http/foo_rce                  2024-01-01        excellent  Yes    Foo RCE
   1   exploit/unix/webapp/bar_upload               2023-05-01        great      No     Bar upload
   2   auxiliary/scanner/http/baz_scanner           2022-02-02        normal     No     Baz scanner check
"""


def test_parse_msf_search_extracts_rows():
    rows = parse_msf_search(_SEARCH_OUTPUT)
    assert len(rows) == 3
    assert rows[0] == {"module_path": "exploit/multi/http/foo_rce",
                       "module_type": "exploit", "rank": "excellent",
                       "check_supported": True}
    assert rows[1]["check_supported"] is False
    assert rows[2]["module_type"] == "auxiliary"


_SEARCH_OUTPUT_BLANK_DATE = """
Matching Modules
================

   #   Name                                        Disclosure Date  Rank       Check  Description
   -   ----                                        ----------------  ----       -----  -----------
   0   auxiliary/scanner/http/blank_date_scanner                      normal     Yes    Blank-date aux scanner
"""


def test_parse_msf_search_handles_blank_disclosure_date():
    # Real msfconsole output frequently omits the Disclosure Date column,
    # especially for auxiliary modules (the primary safe-verify class) --
    # this must not be dropped or misparsed (e.g. rank='No').
    rows = parse_msf_search(_SEARCH_OUTPUT_BLANK_DATE)
    assert len(rows) == 1
    assert rows[0] == {"module_path": "auxiliary/scanner/http/blank_date_scanner",
                       "module_type": "auxiliary", "rank": "normal",
                       "check_supported": True}


def test_parse_msf_search_no_matches_returns_empty():
    assert parse_msf_search("No results from search\n") == []


def test_parse_msf_search_empty_input_returns_empty():
    assert parse_msf_search("") == []


def test_classify_exploit_with_check_is_safe_verify():
    row = {"module_path": "exploit/multi/http/foo_rce", "module_type": "exploit",
          "rank": "excellent", "check_supported": True}
    assert classify(row) == "safe-verify"


def test_classify_exploit_without_check_is_unsafe():
    row = {"module_path": "exploit/unix/webapp/bar_upload", "module_type": "exploit",
          "rank": "great", "check_supported": False}
    assert classify(row) == "unsafe"


def test_classify_auxiliary_is_safe_verify_regardless_of_check():
    row = {"module_path": "auxiliary/scanner/http/baz_scanner",
          "module_type": "auxiliary", "rank": "normal", "check_supported": False}
    assert classify(row) == "safe-verify"


def test_classify_dos_category_is_unsafe_even_with_check():
    row = {"module_path": "auxiliary/dos/http/slowloris", "module_type": "auxiliary",
          "rank": "normal", "check_supported": True}
    assert classify(row) == "unsafe"


class _FakeResult:
    def __init__(self, stdout):
        self.stdout = stdout


def test_lookup_calls_runner_with_cve_id_and_classifies():
    calls = []

    def fake_runner(tool_name, target):
        calls.append((tool_name, target))
        return _FakeResult(_SEARCH_OUTPUT)

    out = lookup("CVE-2024-12345", fake_runner)
    assert calls == [("msf-search", "CVE-2024-12345")]
    assert len(out) == 3
    assert out[0]["cve_id"] == "CVE-2024-12345"
    assert out[0]["classification"] == "safe-verify"
    assert out[1]["classification"] == "unsafe"


def test_lookup_fails_soft_on_runner_exception():
    def broken_runner(tool_name, target):
        raise RuntimeError("container down")

    assert lookup("CVE-2024-12345", broken_runner) == []


def test_lookup_fails_soft_on_missing_stdout_attr():
    assert lookup("CVE-2024-12345", lambda t, c: None) == []


def test_lookup_rejects_malformed_cve_id_without_calling_runner():
    # A CVE id containing ';' could inject arbitrary msfconsole commands via
    # the -x argument (msfconsole treats ';' as a command separator) -- this
    # must be rejected BEFORE runner_fn is ever invoked, not just yield [].
    calls = []

    def fake_runner(tool_name, target):
        calls.append((tool_name, target))
        return _FakeResult(_SEARCH_OUTPUT)

    assert lookup("CVE-2024-1;exploit", fake_runner) == []
    assert calls == [], "runner_fn must not be called for a malformed cve_id"


def test_lookup_rejects_empty_cve_id_without_calling_runner():
    calls = []

    def fake_runner(tool_name, target):
        calls.append((tool_name, target))
        return _FakeResult(_SEARCH_OUTPUT)

    assert lookup("", fake_runner) == []
    assert calls == []


def test_lookup_accepts_well_formed_cve_id():
    def fake_runner(tool_name, target):
        return _FakeResult(_SEARCH_OUTPUT)

    out = lookup("CVE-2024-12345", fake_runner)
    assert len(out) == 3


def test_annotate_adds_msf_note_safe_verify_first():
    def fake_runner(tool_name, target):
        return _FakeResult(_SEARCH_OUTPUT)

    cves = [{"cve_id": "CVE-2024-12345", "product": "Foo"}]
    out = annotate(cves, fake_runner)
    assert out is not cves                     # new list, doesn't mutate input
    assert cves[0].get("msf_note") is None      # original untouched
    note = out[0]["msf_note"]
    assert note.index("exploit/multi/http/foo_rce") < note.index("bar_upload")
    assert "safe to verify" in note
    assert "NOT executed" in note


def test_annotate_empty_note_when_no_candidates():
    def empty_runner(tool_name, target):
        return _FakeResult("No results from search\n")

    out = annotate([{"cve_id": "CVE-X"}], empty_runner)
    assert out[0]["msf_note"] == ""


def test_annotate_only_looks_up_first_cap_candidates():
    calls = []

    def fake_runner(tool_name, target):
        calls.append(target)
        return _FakeResult("No results from search\n")

    cves = [{"cve_id": f"CVE-2024-{1000 + i}"} for i in range(12)]
    out = annotate(cves, fake_runner)
    assert len(out) == 12
    # only the first 8 (the same cap _format_cve_leads renders) trigger a
    # lookup -- the rest get msf_note: "" without spawning msfconsole.
    assert len(calls) == 8
    assert calls == [c["cve_id"] for c in cves[:8]]
    for c in out[8:]:
        assert c["msf_note"] == ""


def test_annotate_memoizes_lookup_by_cve_id_within_one_call():
    calls = []

    def fake_runner(tool_name, target):
        calls.append(target)
        return _FakeResult(_SEARCH_OUTPUT)

    cves = [{"cve_id": "CVE-2024-9999"}, {"cve_id": "CVE-2024-9999"}]
    out = annotate(cves, fake_runner)
    assert calls == ["CVE-2024-9999"], "duplicate cve_id must only trigger one runner_fn call"
    assert out[0]["msf_note"] == out[1]["msf_note"]
    assert out[0]["msf_note"] != ""


def test_annotate_preserves_all_original_cve_fields():
    def fake_runner(tool_name, target):
        return _FakeResult("No results from search\n")

    cves = [{"cve_id": "CVE-X", "product": "Foo", "tier": "confirmed-version"}]
    out = annotate(cves, fake_runner)
    assert out[0]["product"] == "Foo"
    assert out[0]["tier"] == "confirmed-version"
