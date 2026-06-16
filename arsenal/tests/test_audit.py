from amaterasu.arsenal.audit import (
    validate_schema, find_orphans, coverage_gaps, load_capabilities,
)


def _cap(**kw):
    base = dict(id="ssrf-hunting", category="web", impact_tier=2,
                members=["a/ssrf", "b/ssrf"], decision="merge",
                vuln_class="ssrf", canonical="a/ssrf", merge_from=["b/ssrf"],
                rationale="x", target="t")
    base.update(kw)
    return base


def test_schema_accepts_valid():
    assert validate_schema([_cap()]) == []


def test_schema_rejects_bad_decision():
    errs = validate_schema([_cap(decision="keep")])
    assert any("decision" in e for e in errs)


def test_schema_rejects_dangling_canonical():
    errs = validate_schema([_cap(canonical="z/none")])
    assert any("canonical" in e for e in errs)


def test_schema_rejects_merge_from_not_in_members():
    errs = validate_schema([_cap(merge_from=["z/none"])])
    assert any("merge_from" in e for e in errs)


def test_schema_drop_allows_null_canonical():
    assert validate_schema([_cap(decision="drop", canonical=None, merge_from=[])]) == []


def test_orphans_detects_unassigned_raw_id():
    caps = [_cap(members=["a/ssrf"])]
    orphans = find_orphans(caps, raw_ids={"a/ssrf", "b/lonely"})
    assert "b/lonely" in orphans


def test_orphans_strips_section_suffix():
    caps = [_cap(members=["a/multi#ssrf"])]
    orphans = find_orphans(caps, raw_ids={"a/multi"})
    assert orphans == []                       # base id counts as covered


def test_coverage_gaps_flags_high_impact_with_no_adopted():
    caps = [_cap(id="rce-hunting", vuln_class="rce", decision="drop",
                 canonical=None, merge_from=[])]
    gaps = coverage_gaps(caps)
    assert "rce" in gaps


def test_coverage_gaps_clear_when_adopted():
    caps = [_cap(id="rce-hunting", vuln_class="rce", decision="adopt",
                 canonical="a/ssrf", merge_from=[])]
    assert "rce" not in coverage_gaps(caps)
