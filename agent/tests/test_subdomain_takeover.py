"""Tests for the deterministic subdomain-takeover (dangling-CNAME) oracle.

All DNS/HTTP is injected via fakes — these tests do NO real network I/O.
"""
from amaterasu.agent import subdomain_takeover as sdt


# --- fake seams -------------------------------------------------------------

def _resolver(cname_map):
    def resolve_cname(host):
        return cname_map.get(host)
    return resolve_cname


def _http(body_map, status=200):
    def http_get(url):
        # url is https://<host>; strip scheme to look up the host body
        host = url.split("://", 1)[-1].rstrip("/")
        if host not in body_map:
            return None          # connection failed / no HTTP server
        return (status, body_map[host])
    return http_get


def _a(a_map):
    def resolve_a(name):
        return list(a_map.get(name, []))
    return resolve_a


# --- CONFIRMED via HTTP unclaimed-signature path ---------------------------

def test_s3_nosuchbucket_confirmed():
    r = sdt.check_host(
        "assets.example.com",
        resolve_cname=_resolver({"assets.example.com": "mybucket.s3.amazonaws.com"}),
        http_get=_http({"assets.example.com":
                        "<Error><Code>NoSuchBucket</Code>"
                        "<Message>The specified bucket does not exist</Message></Error>"}),
    )
    assert r is not None and r.confirmed is True
    assert r.provider == "aws-s3"
    assert r.path == "http-signature"


def test_github_pages_unclaimed_confirmed():
    r = sdt.check_host(
        "blog.example.com",
        resolve_cname=_resolver({"blog.example.com": "someorg.github.io"}),
        http_get=_http({"blog.example.com":
                        "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>"}),
    )
    assert r.confirmed is True and r.provider == "github-pages"


def test_heroku_no_such_app_confirmed():
    r = sdt.check_host(
        "app.example.com",
        resolve_cname=_resolver({"app.example.com": "dead-app.herokuapp.com"}),
        http_get=_http({"app.example.com": "No such app\nThere's nothing here."}),
    )
    assert r.confirmed is True and r.provider == "heroku"


def test_fastly_unknown_domain_confirmed():
    r = sdt.check_host(
        "cdn.example.com",
        resolve_cname=_resolver({"cdn.example.com": "example.map.fastly.net"}),
        http_get=_http({"cdn.example.com":
                        "Fastly error: unknown domain cdn.example.com. "
                        "Please check that this domain has been added to a service."}),
    )
    assert r.confirmed is True and r.provider == "fastly"


def test_signature_match_is_case_insensitive():
    r = sdt.check_host(
        "x.example.com",
        resolve_cname=_resolver({"x.example.com": "b.s3.amazonaws.com"}),
        http_get=_http({"x.example.com": "code: NOSUCHBUCKET"}),
    )
    assert r.confirmed is True


# --- CONFIRMED via DNS dangling (NXDOMAIN on the CNAME target) -------------

def test_dns_dangling_heroku_confirmed_without_http():
    # Deprovisioned Heroku app: CNAME still points at *.herokuapp.com but the
    # target no longer resolves (NXDOMAIN) and there is no HTTP server at all.
    r = sdt.check_host(
        "gone.example.com",
        resolve_cname=_resolver({"gone.example.com": "dead-app.herokuapp.com"}),
        http_get=_http({}),                       # no HTTP server -> None
        resolve_a=_a({}),                         # NXDOMAIN on the CNAME target
    )
    assert r.confirmed is True and r.path == "dns-dangling"


# --- FP-SAFETY: a live site on the same provider is NOT confirmed ----------

def test_live_github_pages_site_not_confirmed():
    r = sdt.check_host(
        "live.example.com",
        resolve_cname=_resolver({"live.example.com": "someorg.github.io"}),
        http_get=_http({"live.example.com":
                        "<html><title>My Real Blog</title>...</html>"}),
        resolve_a=_a({"someorg.github.io": ["185.199.108.153"]}),
    )
    assert r is not None
    assert r.provider == "github-pages"
    assert r.confirmed is False          # CNAME to provider, but NO unclaimed signature


def test_live_s3_bucket_not_confirmed():
    # bucket exists and serves content -> no NoSuchBucket signature, resolves.
    r = sdt.check_host(
        "assets.example.com",
        resolve_cname=_resolver({"assets.example.com": "live.s3.amazonaws.com"}),
        http_get=_http({"assets.example.com": "<html>real static site</html>"}),
        resolve_a=_a({"live.s3.amazonaws.com": ["52.216.0.1"]}),
    )
    assert r.confirmed is False


def test_dns_dangling_not_fired_when_target_still_resolves():
    # NXDOMAIN path must NOT fire if the CNAME target still resolves.
    r = sdt.check_host(
        "app.example.com",
        resolve_cname=_resolver({"app.example.com": "live-app.herokuapp.com"}),
        http_get=_http({}),
        resolve_a=_a({"live-app.herokuapp.com": ["50.19.0.1"]}),
    )
    assert r.confirmed is False


# --- NOT A CANDIDATE: no CNAME, or CNAME to a non-provider ------------------

def test_no_cname_is_not_a_candidate():
    assert sdt.check_host(
        "example.com",
        resolve_cname=_resolver({}),
        http_get=_http({"example.com": "whatever"}),
    ) is None


def test_cname_to_non_provider_is_not_a_candidate():
    assert sdt.check_host(
        "internal.example.com",
        resolve_cname=_resolver({"internal.example.com": "lb.internal.example.com"}),
        http_get=_http({"internal.example.com": "NoSuchBucket"}),  # body ignored: wrong CNAME
    ) is None


# --- SCOPE: an out-of-scope host is never probed ---------------------------

def test_out_of_scope_host_never_probed():
    calls = {"cname": 0, "http": 0}

    def resolve_cname(host):
        calls["cname"] += 1
        return "x.s3.amazonaws.com"

    def http_get(url):
        calls["http"] += 1
        return (200, "NoSuchBucket")

    r = sdt.check_host(
        "evil.out-of-scope.com",
        resolve_cname=resolve_cname,
        http_get=http_get,
        in_scope_fn=lambda u: False,
    )
    assert r is None
    assert calls == {"cname": 0, "http": 0}     # detection only, and never touched OOS host


# --- emission in the existing finding / surface shapes ---------------------

def test_as_finding_shape():
    r = sdt.check_host(
        "assets.example.com",
        resolve_cname=_resolver({"assets.example.com": "b.s3.amazonaws.com"}),
        http_get=_http({"assets.example.com": "NoSuchBucket"}),
    )
    f = sdt.as_finding(r)
    assert f["vuln_class"] == "subdomain-takeover"
    assert f["host"] == "assets.example.com"
    assert f["url"] == "https://assets.example.com"
    assert f["confidence"] == "strong"
    assert f["severity"]                      # non-empty
    assert "NoSuchBucket" in f["poc"] or "NoSuchBucket" in f["evidence"]
    # ROE: detection-only — the PoC must NOT instruct claiming/registering.
    assert "aws s3api create-bucket" not in f["poc"].lower()
    assert "register" not in f["poc"].lower()


def test_as_surface_shape():
    r = sdt.check_host(
        "assets.example.com",
        resolve_cname=_resolver({"assets.example.com": "b.s3.amazonaws.com"}),
        http_get=_http({"assets.example.com": "NoSuchBucket"}),
    )
    s = sdt.as_surface(r)
    assert s["url"] == "https://assets.example.com"
    assert s["vuln_class"] == "subdomain-takeover"
    assert s["source"] == "subdomain-takeover-oracle"


# --- scan_hosts: batch wrapper returns only CONFIRMED findings -------------

def test_scan_hosts_returns_only_confirmed():
    cname = {"take.example.com": "b.s3.amazonaws.com",
             "live.example.com": "org.github.io",
             "plain.example.com": "lb.corp.example.com"}
    bodies = {"take.example.com": "NoSuchBucket",
              "live.example.com": "<html>real site</html>",
              "plain.example.com": "hello"}
    findings = sdt.scan_hosts(
        ["take.example.com", "live.example.com", "plain.example.com"],
        resolve_cname=_resolver(cname),
        http_get=_http(bodies),
        resolve_a=_a({"org.github.io": ["185.199.108.153"]}),
    )
    hosts = {f["host"] for f in findings}
    assert hosts == {"take.example.com"}          # only the confirmed one
    assert all(f["vuln_class"] == "subdomain-takeover" for f in findings)


# --- run_scan: production entry (egress gate + injected seams) --------------

def test_run_scan_confirms_with_injected_seams():
    cname = {"take.example.com": "b.s3.amazonaws.com",
             "plain.example.com": "lb.corp.example.com"}
    bodies = {"take.example.com": "NoSuchBucket"}
    findings = sdt.run_scan(
        ["take.example.com", "plain.example.com", "take.example.com"],
        in_scope_fn=lambda u: True,
        resolve_cname=_resolver(cname),
        http_get=_http(bodies),
        resolve_a=_a({}))
    assert {f["host"] for f in findings} == {"take.example.com"}
    assert findings[0]["confidence"] == "strong"


def test_run_scan_egress_down_skips_http_signature_path():
    # Egress down: no bare-IP GET -> the HTTP-signature path cannot confirm.
    # A provider that is ONLY http-signature-vulnerable (not nxdomain) yields nothing.
    cname = {"take.example.com": "b.s3.amazonaws.com"}  # s3 = http-signature only
    findings = sdt.run_scan(
        ["take.example.com"], in_scope_fn=lambda u: True, egress_ok=False,
        resolve_cname=_resolver(cname), resolve_a=_a({}))
    assert findings == []


def test_run_scan_egress_down_still_confirms_dns_dangling():
    # DNS-dangling path needs no HTTP: a heroku (nxdomain_vulnerable) CNAME whose
    # target no longer resolves confirms even with egress down.
    cname = {"gone.example.com": "app.herokuapp.com"}
    findings = sdt.run_scan(
        ["gone.example.com"], in_scope_fn=lambda u: True, egress_ok=False,
        resolve_cname=_resolver(cname), resolve_a=_a({}))  # herokuapp target NXDOMAIN
    assert {f["host"] for f in findings} == {"gone.example.com"}
    assert findings[0]["detection_path"] == "dns-dangling"


def test_run_scan_out_of_scope_host_never_probed():
    findings = sdt.run_scan(
        ["take.example.com"], in_scope_fn=lambda u: False,
        resolve_cname=_resolver({"take.example.com": "b.s3.amazonaws.com"}),
        http_get=_http({"take.example.com": "NoSuchBucket"}), resolve_a=_a({}))
    assert findings == []
