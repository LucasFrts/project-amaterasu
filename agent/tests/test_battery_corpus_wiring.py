import pytest
"""Task 7 (docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md):
the battery consumes the corpus. `_corpus_endpoints` turns ranked corpus
items (Task 5's `rank_corpus` row shape) into endpoint dicts; `_run_battery`
UNIONS them with the existing mined-surface endpoints and hands BOTH to the
real `assemble()`/`loader.match_templates` pipeline, never a hand-built,
payload-less `Scenario` -- a corpus endpoint gets a real template match (real
payload + judged oracle) when one exists, and is simply never sent when one
doesn't (round-1 fix: the predecessor's hand-built `payload=""`/`diff(no
expect)` scenario could never score and displaced the whole seed-template
battery for any host that had a corpus -- see the review-focus findings this
test file replaces coverage for).

These tests deliberately do NOT monkeypatch `battery.executor.run`: the
bug class under test (empty payload, no judged oracle, destructive method,
dropped auth headers, template-id collapse) is only visible to the REAL
executor/oracle, never to a fake that just records scenarios.
"""
from urllib.parse import parse_qs, urlparse

from amaterasu.agent import config
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.pacer import Pacer


def _apex(tmp_path, host="h"):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain(host, live=True, tech=[])
    sd = apex.subdomain(host)
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    return apex, apex.subdomain(host)


def _row(url, *, param, inject_at="param", vuln_class="generic", tier=2,
        content_type=None, method="GET", headers=None):
    """A Task 5 `rank_corpus` row, minus the real `RequestRecord` (a plain
    stand-in with just the attributes `_corpus_endpoints` reads)."""

    class _Rec:
        pass

    rec = _Rec()
    rec.url = url
    rec.method = method
    rec.content_type = content_type
    rec.headers = dict(headers or {})
    return {"record": rec, "inject_at": inject_at, "param": param,
            "vuln_class": vuln_class, "tier": tier, "why": "test"}


def _dead_send(method, url, headers, body):
    return {"status": 404, "headers": {}, "body": "not found"}


class _Recorder:
    """A real, no-fake send_fn: logs every call and answers a benign 404 (so
    nothing accidentally scores a verdict unless a test's own send_fn wants
    it to) unless a subclass/override says otherwise."""

    def __init__(self):
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, dict(headers or {}), body))
        return {"status": 404, "headers": {}, "body": "not found"}


def test_destructive_method_corpus_item_is_never_sent(tmp_path):
    """Finding 1/12: a captured DELETE/POST must never reach the battery
    sender. Fails (pre-fix) because `_corpus_scenario` copied `rec.method`
    straight into the sent `Scenario`, so two unconfirmed DELETEs hit the
    wire for this endpoint."""
    _, sd = _apex(tmp_path)
    rec = _Recorder()
    corpus_items = [_row("http://h/api/users/42", param="id", method="DELETE")]
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=rec,
                              corpus_items=corpus_items)
    assert not any("/api/users/42" in c[1] for c in rec.calls)
    assert brief["scenario_stats"]["corpus_refused_destructive"] == 1


def test_a_post_corpus_item_is_also_refused_not_sent(tmp_path):
    _, sd = _apex(tmp_path)
    rec = _Recorder()
    corpus_items = [_row("http://h/api/transfer", param="amount", method="POST")]
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=rec,
                              corpus_items=corpus_items)
    assert not any("/api/transfer" in c[1] for c in rec.calls)
    assert brief["scenario_stats"]["corpus_refused_destructive"] == 1


def test_corpus_scenario_carries_a_real_payload_and_oracle(tmp_path):
    """Finding 2/7/13: a corpus endpoint whose param matches a real template
    (here: `id` -> sqli templates) must be assembled with a real payload and
    a real oracle, never `payload=""` + a bare `diff` oracle that can never
    fire. Routed through the real `assemble()` call inside `_run_battery` --
    inspect what actually got matched by capturing the executor's input via
    a thin wrapper around `battery.executor.run` is avoided on purpose (see
    module docstring); instead this reads the module `assemble()` was given,
    which is the same thing `_run_battery` builds."""
    from amaterasu.agent.battery.assemble import assemble
    from amaterasu.agent.battery.executor import DEFAULT_MAX_SCENARIOS  # noqa: F401

    endpoints = orch._corpus_endpoints(
        None, "http://h",
        corpus_items=[_row("http://h/a", param="id")])
    scenarios = assemble(host="http://h", fingerprint={"server": "nginx"},
                         endpoints=endpoints, suspected=[], in_scope=["h"])
    assert scenarios, "the id param must match at least one sqli template"
    assert any(s.payload for s in scenarios)
    assert all(s.oracle.type != "diff" or s.oracle.expect for s in scenarios)


def test_real_executor_sends_distinct_baseline_and_primary_for_a_corpus_item(tmp_path):
    """Finding 2/7/13/17's concrete failure mode: the predecessor sent the
    SAME empty-value request twice (baseline and primary, both payload="").
    Drives the REAL executor end to end with a param ("q") that matches the
    xss-reflected-marker template (oracle type "reflection", which needs a
    baseline) and asserts the two sends differ."""
    _, sd = _apex(tmp_path)
    seen = []

    def echo_send(method, url, headers, body):
        q = parse_qs(urlparse(url).query).get("q", [""])[0]
        seen.append(url)
        return {"status": 200, "headers": {},
                "body": f"<html><body>Results for: {q}</body></html>"}

    corpus_items = [_row("http://h/search", param="q", vuln_class="xss")]
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=echo_send,
                              corpus_items=corpus_items)
    # Two distinct requests to /search (baseline with no/blank q, primary with
    # the real payload) -- not one request sent twice.
    search_calls = [u for u in seen if "/search" in u]
    assert len(set(search_calls)) >= 2, search_calls
    # And the real oracle must have found something: the xss template's
    # payload lands in the body unencoded, right next to its own breakout
    # chars -- a strong reflection verdict, not an unconditional "none".
    tiers = {r["tier"] for r in brief["results"] if r.get("vuln_class") == "xss"}
    assert "strong" in tiers, brief["results"]
    # A class that produced a strong hit must never also show up as cleared
    # (finding 16: cleared must mean "ran with a judged oracle and found
    # nothing", never "never actually probed").
    assert "xss" not in brief["cleared_classes"]


def test_non_canonical_param_name_reaches_the_real_executor_via_class_profile(tmp_path):
    """R6: `redirect_url` is NOT in open-redirect-param's hardcoded
    param_profile list (redirect/redirect_uri/redirecturl/url/uri/next/
    return/returnurl/callback/continue/dest/destination/goto) -- before R6
    this corpus item matched NO template and was never sent, no matter how
    the ranking/budget/bucketing stages treated it. With class_profile
    binding (the item's own vuln_class='open-redirect', corpus_rank.py's
    bucket classification), it now reaches the REAL open-redirect-param
    template and the real executor sends it."""
    _, sd = _apex(tmp_path)
    seen = []

    def send_fn(method, url, headers, body):
        seen.append(url)
        return {"status": 302, "headers": {"Location": "https://attacker.example/"},
               "body": ""}

    corpus_items = [_row("http://h/go", param="redirect_url", vuln_class="open-redirect")]
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=send_fn,
                              corpus_items=corpus_items)
    redirect_calls = [u for u in seen if "redirect_url" in u]
    assert redirect_calls, "the non-canonical param never reached the real executor"
    assert any(r.get("vuln_class") == "open-redirect" for r in brief["results"])


def test_seed_template_battery_still_runs_when_a_corpus_is_given(tmp_path):
    """Finding 8/17: a corpus must UNION with the mined-surface battery, not
    replace it. With no mined surface recorded, `_battery_endpoints` falls
    back to the bare root `/` endpoint, which several header/path-profile-
    less seed templates (cors, host-header, info-disclosure, ...) always
    match -- `matched_total` must stay nonzero even though a corpus item was
    also supplied."""
    _, sd = _apex(tmp_path)
    rec = _Recorder()
    corpus_items = [_row("http://h/a", param="id")]
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=rec,
                              corpus_items=corpus_items)
    assert brief["scenario_stats"]["matched_total"] > 0


def test_corpus_items_on_distinct_endpoints_are_each_reachable(tmp_path):
    """Finding 4/9/15/18: two distinct corpus endpoints of the same vuln
    class must not collapse into one scenario identity. Routing through
    `assemble()`'s own `scenario_key` (keyed on url/param/inject_at, not a
    hand-rolled `corpus:<class>` id) keeps them distinct."""
    from amaterasu.agent.battery.assemble import assemble
    endpoints = orch._corpus_endpoints(
        None, "http://h",
        corpus_items=[_row("http://h/a", param="id"), _row("http://h/b", param="user")])
    scenarios = assemble(host="http://h", fingerprint={"server": "nginx"},
                         endpoints=endpoints, suspected=[], in_scope=["h"])
    urls = {s.url for s in scenarios}
    assert {"http://h/a", "http://h/b"} <= urls


def test_corpus_headers_survive_into_the_sent_request(tmp_path):
    """Finding 5/19: a corpus endpoint's own (non-credential) headers must
    not be collected and then silently dropped -- they must reach the
    actual battery send so the authed/tenant-scoped request it reproduces is
    the one that was actually reachable."""
    _, sd = _apex(tmp_path)
    rec = _Recorder()
    corpus_items = [_row("http://h/a", param="id", headers={"X-Tenant": "acme"})]
    orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=rec,
                      corpus_items=corpus_items)
    a_calls = [c for c in rec.calls if "/a" in c[1]]
    assert a_calls, "expected at least one send to the /a endpoint"
    assert any(c[2].get("X-Tenant") == "acme" for c in a_calls), rec.calls


def test_corpus_credential_headers_are_never_stored_let_alone_sent(tmp_path):
    """`agent/corpus.py`'s own invariant (never store Cookie/Authorization);
    confirms the battery path doesn't accidentally reintroduce one even if a
    test harness hands a record with one set directly (bypassing
    `RequestRecord.from_capture`'s own stripping)."""
    _, sd = _apex(tmp_path)
    rec = _Recorder()
    corpus_items = [_row("http://h/a", param="id",
                         headers={"Cookie": "session=SECRET", "X-Tenant": "acme"})]
    orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=rec,
                      corpus_items=corpus_items)
    for c in rec.calls:
        assert "Cookie" not in c[2] and "cookie" not in {k.lower() for k in c[2]}


def test_corpus_scenarios_respect_the_existing_per_host_budget(tmp_path):
    _, sd = _apex(tmp_path)
    rec = _Recorder()
    # every item's param matches at least one sqli template, so each
    # contributes real (non-empty) scenarios to assemble()'s input.
    corpus_items = [_row(f"http://h/a{i}", param="id") for i in range(50)]
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=rec,
                              corpus_items=corpus_items, budget=5)
    assert brief["scenario_stats"]["assembled_total"] <= 5


def test_every_battery_send_is_paced_through_the_real_pacer(tmp_path):
    """Finding 6: `_run_battery` must route sends through `Pacer.wrap()` (the
    one shared, destination-host-aware seam), not a hand-rolled copy. Uses a
    REAL `Pacer` (high rate + a no-op sleep_fn, so the test never actually
    waits) and checks its own `stats()` -- a hand-rolled pacer keyed on the
    first positional arg (the HTTP method) would show per_host keys like
    "GET"/"POST" instead of the real destination host."""
    _, sd = _apex(tmp_path)
    rec = _Recorder()
    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)
    corpus_items = [_row("http://h/a", param="id")]
    orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=rec,
                      corpus_items=corpus_items, pacer=pacer)
    stats = pacer.stats()
    assert stats["acquired"] >= len(rec.calls) and stats["acquired"] > 0
    assert set(stats["per_host"]) <= {"h"}


def test_no_corpus_falls_back_to_the_existing_surface_path(tmp_path):
    _, sd = _apex(tmp_path)
    eps = orch._battery_endpoints(sd, "http://h")
    assert eps == [{"method": "GET", "path": "/", "params": [], "url": "http://h"}]


def test_battery_phase_threads_a_given_pacer_down_to_run_battery(tmp_path):
    """Finding 3/10/14 (the reachable slice of it): `_battery_phase` (the
    real production call site, not `_run_battery` directly) must actually
    pass a given `pacer` all the way down. `_battery_phase` itself takes
    `corpus_items_by_host` as a plain parameter and is exercised with a real
    corpus below (`test_phase_battery_entry_point_builds_and_threads_a_
    nonempty_corpus`); this test stays focused on the pacer-threading claim
    alone."""
    apex, _sd = _apex(tmp_path)
    rec = _Recorder()
    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)
    ran = orch._battery_phase(apex, in_scope=["h"], send_fn=rec, pacer=pacer)
    assert ran == 1
    assert pacer.stats()["acquired"] > 0


class _AllowAllGate:
    def allows(self, url):
        return True


class _FakeRunState:
    """Minimal duck-typed stand-in for `orchestrator.RunState` -- only the
    attributes `_phase_battery`/`_build_corpus_items_by_host` actually read.
    Deliberately NOT the real dataclass (which needs ~30 unrelated fields):
    this test's whole point is exercising the real `_phase_battery(rs)`
    dispatcher, not re-deriving its construction."""
    def __init__(self, apex, *, runner_fn, send_fn):
        self.apex = apex
        self.gate = _AllowAllGate()
        self.runner_fn = runner_fn
        self.in_scope = ["h"]
        self.elog = None
        self.battery_send_fn = send_fn
        # R2: `_phase_battery` builds its own Pacer with a real clock/sleep
        # unless `rs.mock` -- this test sends no real traffic (fake
        # runner_fn/send_fn), so it is exactly the offline case `mock=True`
        # exists for; without it, R2's archive-crawl pacing would burn real
        # wall-clock seconds for a pure wiring unit test.
        self.mock = True
        # F4 (Stage-5 correction round, slice0): `_phase_battery` now reads
        # `rs.battery_refresh` to thread into `_battery_phase`'s `refresh=`.
        self.battery_refresh = False

    def set_phase(self, phase):
        pass


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout


def test_phase_battery_entry_point_builds_and_threads_a_nonempty_corpus(tmp_path, monkeypatch):
    """Fix-round findings 1/14/16: before this fix, `harvest_requests` /
    `probe_corpus` / `rank_corpus` had zero production callers -- the real
    `_phase_battery(rs)` entry point called `_battery_phase` WITHOUT
    `corpus_items_by_host`, so a real orchestrator run never saw a
    non-empty corpus and `_corpus_endpoints` never ran. This test drives the
    REAL `_phase_battery(rs)` dispatcher (not `_run_battery`/`_battery_phase`
    directly) and goes red if that wiring is ever removed."""
    # A real-looking host -- `harvest_requests` gates every host through
    # `recon._valid_host`, which the bare "h" the other tests in this file
    # use (safe for them: they call `_run_battery`/`_battery_endpoints`
    # directly with a `base_url`, never through the harvest's own host
    # validation) would fail.
    apex, _sd = _apex(tmp_path, host="example.com")

    def runner_fn(tool, target, **kwargs):
        if tool == "gau":
            return _Res(stdout="http://example.com/legacy/export?path=1\n")
        return _Res(stdout="")

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "ok"}

    rs = _FakeRunState(apex, runner_fn=runner_fn, send_fn=send_fn)
    rs.in_scope = ["example.com"]

    captured = {}
    real_run_battery = orch._run_battery

    def _spy_run_battery(sd, **kwargs):
        captured["corpus_items"] = kwargs.get("corpus_items")
        return real_run_battery(sd, **kwargs)

    monkeypatch.setattr(orch, "_run_battery", _spy_run_battery)

    orch._phase_battery(rs)

    assert captured["corpus_items"], (
        "corpus_items_by_host reached _run_battery empty -- the harvest -> "
        "probe -> rank pipeline did not produce a corpus from the real "
        "_phase_battery(rs) entry point")
    assert any(item["record"].url.endswith("/legacy/export")
              for item in captured["corpus_items"])


def test_phase_battery_feeds_the_mined_js_catalog_into_the_corpus(tmp_path, monkeypatch):
    """The 2026-11-04 juice-shop benchmark's `corpus` subsystem read ERROR
    (`harvested=6, ranked=0, bound=0`) because the archive tools return only
    static bundle URLs on an SPA, while `recon/api_catalog.json` -- mined in the
    SAME run -- held 62 endpoints, 21 of them param-carrying. The corpus stage
    must read that catalog, or the richest param surface a run owns never
    reaches the battery."""
    apex, _sd = _apex(tmp_path, host="example.com")
    # The apex's own name is the base the catalog paths are relative to (a real
    # run's apex dir IS the apex host); the tmp_path fixture names it "apex".
    apex.state["name"] = "example.com"
    apex.save()
    recon = apex.dir / "recon"
    recon.mkdir(parents=True, exist_ok=True)
    import json as _json
    (recon / "api_catalog.json").write_text(_json.dumps({"catalog": [
        {"method": "GET", "path": "/rest/user/security-question", "params": ["email"]},
        {"method": "GET", "path": "/nftMintListen", "params": ["q"]},
    ]}), encoding="utf-8")

    def runner_fn(tool, target, **kwargs):
        return _Res(stdout="")      # archive tools find nothing -- the SPA case

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "ok"}

    rs = _FakeRunState(apex, runner_fn=runner_fn, send_fn=send_fn)
    rs.in_scope = ["example.com"]

    captured = {}
    real_run_battery = orch._run_battery

    def _spy_run_battery(sd, **kwargs):
        captured["corpus_items"] = kwargs.get("corpus_items")
        return real_run_battery(sd, **kwargs)

    monkeypatch.setattr(orch, "_run_battery", _spy_run_battery)
    orch._phase_battery(rs)

    items = captured.get("corpus_items") or []
    assert items, "the mined catalog produced no corpus at all"
    params = {i["param"] for i in items if i["inject_at"] == "param"}
    assert {"email", "q"} <= params, f"catalog params missing from the corpus: {params}"


def test_corpus_reaches_a_nonstandard_port_host_not_just_the_default_port(tmp_path, monkeypatch):
    """`_build_corpus_items_by_host` keys the ranked rows by
    `corpus_probe._host_of(url)`, which returns the NETLOC -- including the port
    (`localhost:3003`) -- while `_battery_phase` looks them up by the
    subdomain's own host (`localhost`, no port). On any nonstandard-port target
    the two never match, so `host_corpus` is None and the entire ranked corpus
    is silently dropped on the floor.

    That is every loopback eval run. The 2026-11-04 benchmark harvested 68
    records, probed 68, found 47 live and ranked 144 injection points -- and
    still reported `bound=0` with the `corpus` subsystem in ERROR, because none
    of those 144 items was ever handed to a battery template. Normal internet
    targets (`https://a.t.com/x` -> `a.t.com`) matched by luck, which is why
    every test in this file passed while no eval ever had a working
    corpus -> battery seam."""
    apex, _sd = _apex(tmp_path, host="example.com")
    apex.state["name"] = "example.com"
    apex.save()
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://example.com:8443")

    def runner_fn(tool, target, **kwargs):
        if tool == "gau":
            return _Res(stdout="http://example.com:8443/legacy/export?path=1\n")
        return _Res(stdout="")

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "ok"}

    rs = _FakeRunState(apex, runner_fn=runner_fn, send_fn=send_fn)
    rs.in_scope = ["example.com"]

    captured = {}
    real_run_battery = orch._run_battery

    def _spy_run_battery(sd, **kwargs):
        captured["corpus_items"] = kwargs.get("corpus_items")
        return real_run_battery(sd, **kwargs)

    monkeypatch.setattr(orch, "_run_battery", _spy_run_battery)
    orch._phase_battery(rs)

    assert captured.get("corpus_items"), (
        "the ranked corpus never reached the battery for a nonstandard-port "
        "host -- the per-host key carried the port, the lookup did not")


@pytest.mark.parametrize("netloc,expected", [
    ("localhost:3003", "localhost"),
    ("localhost", "localhost"),
    ("a.t.com", "a.t.com"),
    ("a.t.com:8443", "a.t.com"),
    ("[::1]:3000", "[::1]"),
    ("[::1]", "[::1]"),
    ("", ""),
])
def test_bare_host_strips_the_port_ipv6_safely(netloc, expected):
    assert orch._bare_host(netloc) == expected
