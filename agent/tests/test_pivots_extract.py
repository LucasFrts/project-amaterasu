from amaterasu.agent import pivots


PARENT = pivots.make_lead(url="https://t.example.com/p", host="t.example.com",
                          param="q", vuln_class="", case="ranked", depth=0)


def test_from_agent_builds_child_leads():
    data = {"pivots": [{"url": "https://t.example.com/x", "param": "id",
                        "vuln_class": "idor", "why": "numeric id"}]}
    leads = pivots.from_agent(data, PARENT)
    assert len(leads) == 1
    assert leads[0].vuln_class == "idor"
    assert leads[0].depth == 1
    assert leads[0].case == "pivot"


def test_from_agent_ignores_off_host_and_garbage():
    data = {"pivots": [{"url": "https://evil.org/x", "vuln_class": "xss"},
                       {"why": "no url"}, "notadict"]}
    # off-host kept as a Lead but will be rejected at push-time; garbage dropped here
    leads = pivots.from_agent(data, PARENT)
    assert all(isinstance(l, pivots.Lead) for l in leads)
    assert len(leads) == 1   # only the dict with a url survives


def test_extract_reflected_param_to_xss():
    resp = ("HTTP/1.1 200 OK\n\n<html>echo zzqmarker123 here</html>")
    p = pivots.make_lead(url="https://t.example.com/s?in=zzqmarker123",
                         host="t.example.com", param="in", vuln_class="")
    leads = pivots.extract_pivots([resp], p)
    assert any(l.vuln_class == "xss" for l in leads)


def test_extract_stack_trace_to_sqli():
    resp = "HTTP/1.1 500\n\njava.sql.SQLException: SQLSTATE[42000] near WHERE"
    leads = pivots.extract_pivots([resp], PARENT)
    assert any(l.vuln_class == "sqli" for l in leads)


def test_extract_location_to_recon_lead():
    resp = "HTTP/1.1 302 Found\nLocation: https://t.example.com/admin/panel\n\n"
    leads = pivots.extract_pivots([resp], PARENT)
    assert any(l.url.endswith("/admin/panel") and l.vuln_class == "" for l in leads)


def test_merge_dedups_agent_wins():
    a = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                         param="id", vuln_class="idor", case="pivot", depth=1)
    e = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                         param="id", vuln_class="idor", case="pivot", depth=1)
    merged = pivots.merge([a], [e])
    assert len(merged) == 1
    assert merged[0] is a
