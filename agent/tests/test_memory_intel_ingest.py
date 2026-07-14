from amaterasu.agent.memory.intel_ingest import intel_records, secret_records


def test_intel_records_one_per_hit():
    intel = [{"cve": "CVE-2024-1", "title": "Next.js SSRF", "source": "watchstack"},
             {"ref": "writeup-42", "title": "image-proxy bypass"}]
    recs = intel_records("app.x.com", "ssrf", intel)
    assert len(recs) == 2
    assert all(r.kind == "intel" and r.host == "app.x.com" for r in recs)
    assert recs[0].claim == "CVE-2024-1"          # cve preferred as the claim
    assert recs[1].claim == "writeup-42"          # ref when no cve


def test_intel_records_tolerates_sparse_hit():
    recs = intel_records("h", "idor", [{"title": "only a title"}])
    assert len(recs) == 1
    assert recs[0].claim == "only a title"        # falls back to title
    assert recs[0].kind == "intel"


def test_intel_records_empty():
    assert intel_records("h", "idor", []) == []


def test_secret_records_tags_kind_secret():
    secs = [{"rule": "aws-key", "url": "https://h.test/main.js", "validation": ""}]
    recs = secret_records("h.test", secs)
    assert len(recs) == 1
    assert recs[0].kind == "secret"
    assert recs[0].host == "h.test"
    assert "aws-key" in recs[0].claim


def test_secret_records_skips_non_str_non_dict():
    assert secret_records("h.test", [None, 42, ""]) == []


def test_secret_records_accepts_leaklens_str_line():
    # real producer: agent/fingerprint.py::_leaklens_secrets returns rendered str lines
    recs = secret_records("h.test", ["aws-key: https://h.test/main.js [valid]"])
    assert len(recs) == 1
    assert recs[0].kind == "secret"
    assert "aws-key" in recs[0].claim
