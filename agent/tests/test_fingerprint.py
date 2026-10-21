from amaterasu.agent.fingerprint import collect, flat_tech


class _Res:
    def __init__(self, out, ran=True):
        self.stdout, self.ran, self.stderr = out, ran, ""


def _runner(outputs):
    def run(tool, target):
        return _Res(outputs.get(tool, ""))
    return run


def test_collect_full_server_client_js():
    import json as _j
    hx = {"url": "https://h", "status_code": 200, "title": "Home",
          "tech": ["nginx/1.21", "React", "jQuery"], "webserver": "nginx/1.21",
          "cdn_name": "cloudflare",
          "header": {"Server": "nginx", "X-Powered-By": "Express", "Set-Cookie": "a=b"}}
    outputs = {
        "httpx-fp": _j.dumps(hx),
        "nuclei": "[CVE-2023-1234] [http] [high] https://h",
        "katana": "https://h/graphql\nhttps://h/api/v1/users\nhttps://h/main.js.map\nhttps://evil.com/x",
        # linkfinder retired from the fingerprint auto-run (SP2 §7) — katana carries harvest
        "leaklens": _j.dumps([
            {"rule": "aws-access-key", "url": "https://h/main.js", "validation": "valid"}]),
    }
    fp = collect("h", runner_fn=_runner(outputs), in_scope_fn=lambda u: "evil.com" not in u)
    s = fp["server"]
    assert "nginx/1.21" in s["tech"]
    assert s["versions"].get("nginx") == "1.21"      # version parsed
    assert s["waf"] == "cloudflare"                  # WAF/CDN-name heuristic
    assert s["cdn"] == "cloudflare"
    assert s["headers"]["Server"] == "nginx" and "X-Powered-By" in s["headers"]
    assert s["status"] == "200"
    assert "CVE-2023-1234" in s["cve"]
    assert {"name": "react", "version": ""} in fp["client"]["frameworks"]
    assert "jquery" in [f["name"] for f in fp["client"]["frameworks"]]
    eps = fp["js"]["endpoints"]
    assert "https://h/graphql" in eps and "https://h/api/v1/users" in eps   # katana harvest
    assert "https://evil.com/x" not in eps                                  # scope-filtered
    assert "https://h/main.js.map" in fp["js"]["sourcemaps"]
    assert fp["js"]["secrets"] == ["aws-access-key: https://h/main.js [valid]"]


def test_collect_captures_app_title():
    """httpx's page title is the strongest app-identity signal (e.g. "OWASP Juice
    Shop"). Dropping it left the hunter to guess the app from generic libs and
    hallucinate the wrong product (Grafana) -> wrong CVEs -> 0 findings."""
    import json as _j
    hx = {"status_code": 200, "title": "OWASP Juice Shop", "tech": ["jQuery:2.2.4"]}
    fp = collect("h", runner_fn=_runner({"httpx-fp": _j.dumps(hx)}), in_scope_fn=lambda u: True)
    assert fp["server"]["title"] == "OWASP Juice Shop"


def test_collect_skips_deep_js_on_locked_status():
    import json as _j
    hx = {"status_code": 403, "tech": ["Envoy"], "webserver": "envoy"}
    outputs = {"httpx-fp": _j.dumps(hx), "nuclei": "",
               "katana": "https://h/x", "linkfinder": "https://h/y", "leaklens": "sek"}
    fp = collect("h", runner_fn=_runner(outputs), in_scope_fn=lambda u: True)
    assert fp["server"]["status"] == "403"
    assert fp["js"]["endpoints"] == [] and fp["js"]["secrets"] == []   # deep JS skipped on 403


def test_collect_merges_ffuf_and_gau_when_fuzz_ok():
    # Content discovery: with fuzz_ok, deterministic ffuf (brute) + gau (historical)
    # endpoints are merged into the surface map, scope-filtered. This is how an
    # unlinked endpoint like /api/v3/explore_tabs lands in the map instead of only
    # being dug up by hand mid-hunt.
    import json as _j
    hx = {"status_code": 200, "tech": ["nginx"], "webserver": "nginx"}
    outputs = {"httpx-fp": _j.dumps(hx), "nuclei": "", "linkfinder": "",
               "katana": "https://h/crawled",
               "ffuf": "admin\napi/v3/explore_tabs\n",          # ffuf -s: matched paths
               "gau": "https://h/legacy?x=1\nhttps://evil.com/x\n"}
    fp = collect("h", runner_fn=_runner(outputs),
                 in_scope_fn=lambda u: "evil.com" not in u, fuzz_ok=True)
    eps = fp["js"]["endpoints"]
    assert "https://h/crawled" in eps                            # katana still merged
    assert "https://h/admin" in eps                              # ffuf path -> url
    assert "https://h/api/v3/explore_tabs" in eps
    assert "https://h/legacy?x=1" in eps                         # gau historical url
    assert "https://evil.com/x" not in eps                       # scope-filtered


def test_collect_skips_fuzz_by_default():
    # Without fuzz_ok (e.g. internal-tier or active-scan disabled) the active ffuf
    # brute and gau pull are NOT run — surface stays crawl+JS only.
    import json as _j
    hx = {"status_code": 200, "tech": ["nginx"]}
    outputs = {"httpx-fp": _j.dumps(hx), "nuclei": "", "katana": "", "linkfinder": "",
               "ffuf": "admin\n", "gau": "https://h/x"}
    fp = collect("h", runner_fn=_runner(outputs), in_scope_fn=lambda u: True)
    assert "https://h/admin" not in fp["js"]["endpoints"]
    assert "https://h/x" not in fp["js"]["endpoints"]


def test_collect_skips_fuzz_on_locked_status():
    # fuzz_ok set but host is locked (403) -> no active brute against a wall.
    import json as _j
    hx = {"status_code": 403, "tech": ["nginx"]}
    outputs = {"httpx-fp": _j.dumps(hx), "nuclei": "", "ffuf": "admin\n", "gau": "https://h/x"}
    fp = collect("h", runner_fn=_runner(outputs), in_scope_fn=lambda u: True, fuzz_ok=True)
    assert fp["js"]["endpoints"] == []


class _FakeBackend:
    """Minimal BrowserBackend stub for spa_detector wiring tests."""
    def __init__(self, dom="", evaluate_fn=None, fail=False):
        self.dom, self.fail = dom, fail
        self.evaluate_fn = evaluate_fn or (lambda s: False)
        self.closed = False

    def navigate(self, url):
        if self.fail:
            raise RuntimeError("nav failed")

    def snapshot_dom(self):
        return self.dom

    def evaluate(self, script):
        return self.evaluate_fn(script)

    def current_url(self):
        return ""

    def click(self, uid):
        raise NotImplementedError

    def set_cookies(self, cookies, domain):
        return 0

    def observe_network(self, since=None):
        return []

    def get_request(self, ref):
        return {}

    def close(self):
        self.closed = True


def _spa_factory(backend):
    calls = {"n": 0}

    def factory():
        calls["n"] += 1
        return backend
    factory.calls = calls
    return factory


def test_collect_probes_spa_on_thin_200_body_with_no_known_framework():
    import json as _j
    # thin body (content_length small), 200, no client framework in tech
    hx = {"status_code": 200, "title": "", "tech": [], "content_length": 40}
    backend = _FakeBackend(dom="My App\nLoading...",
                           evaluate_fn=lambda s: "__NEXT_DATA__" in s)
    factory = _spa_factory(backend)
    fp = collect("h", runner_fn=_runner({"httpx-fp": _j.dumps(hx)}),
                 in_scope_fn=lambda u: True, backend_factory=factory)
    assert factory.calls["n"] == 1
    assert fp["server"]["title"] == "My App"          # filled from the probe (was empty)
    assert "next.js" in fp["server"]["tech"]           # framework hint appended
    assert backend.closed is True


def test_collect_skips_spa_probe_when_framework_already_detected():
    import json as _j
    hx = {"status_code": 200, "title": "", "tech": ["React"], "content_length": 10}
    backend = _FakeBackend(dom="Should not be read")
    factory = _spa_factory(backend)
    collect("h", runner_fn=_runner({"httpx-fp": _j.dumps(hx)}),
           in_scope_fn=lambda u: True, backend_factory=factory)
    assert factory.calls["n"] == 0    # React already known -> no probe, no quota burned


def test_collect_skips_spa_probe_when_body_not_thin():
    import json as _j
    hx = {"status_code": 200, "title": "Home", "tech": [], "content_length": 50000}
    backend = _FakeBackend(dom="irrelevant")
    factory = _spa_factory(backend)
    collect("h", runner_fn=_runner({"httpx-fp": _j.dumps(hx)}),
           in_scope_fn=lambda u: True, backend_factory=factory)
    assert factory.calls["n"] == 0    # body is large -> not a thin SPA-shell candidate


def test_collect_skips_spa_probe_when_content_length_missing():
    import json as _j
    hx = {"status_code": 200, "title": "Home", "tech": []}   # no content_length field at all
    backend = _FakeBackend(dom="irrelevant")
    factory = _spa_factory(backend)
    collect("h", runner_fn=_runner({"httpx-fp": _j.dumps(hx)}),
           in_scope_fn=lambda u: True, backend_factory=factory)
    assert factory.calls["n"] == 0    # unknown length -> don't guess, don't probe


def test_collect_spa_probe_failure_degrades_without_crashing():
    import json as _j
    hx = {"status_code": 200, "title": "", "tech": [], "content_length": 10}
    backend = _FakeBackend(dom="", fail=True)
    factory = _spa_factory(backend)
    fp = collect("h", runner_fn=_runner({"httpx-fp": _j.dumps(hx)}),
                 in_scope_fn=lambda u: True, backend_factory=factory)
    assert fp["server"]["title"] == ""                 # stayed empty, no crash
    assert fp["server"]["tech"] == []


def test_flat_tech_merges_all():
    fp = {"server": {"tech": ["nginx"], "webserver": "nginx"},
          "client": {"frameworks": [{"name": "react", "version": "18"}], "libs": ["lodash"]},
          "js": {}}
    assert flat_tech(fp) == ["nginx", "react", "lodash"]              # deduped, lowercased
