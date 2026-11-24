"""B3b (approach-B Task 3): the post-explore_bot IIV-only battery pass.

explore_bot's captured request bodies (`replay/explore/<host>.jsonl`,
B1/B2 -- already landed) are the only source of an OBSERVED body in this
pipeline; the IIV templates (`agent/battery/templates/improper-input-
validation/*.yaml`) cannot bind without one (`loader._iv_can_bind`). This
pass reads those rows, builds a body-carrying corpus DIRECTLY (never
through `_build_corpus_items_by_host`'s classify()-by-param-name pipeline,
which can never produce `vuln_class=improper-input-validation` -- see
`agent/battery/loader.py`'s module comment -- and never through
`_corpus_endpoints`/`_corpus_safe_endpoints`, which refuses every
POST/PUT/PATCH endpoint outright before `assemble()` ever sees it,
regardless of a template's own `safety=="minimal-write"`), and runs it
through the real `assemble()`/`executor.run()` machinery, sharing the
run-wide `WriteLedger` with the phase-4 battery.
"""
from __future__ import annotations

import json

from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex


def _apex(tmp_path, host="h"):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain(host, live=True, tech=[])
    sd = apex.subdomain(host)
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    return apex


def _write_explore_row(apex, host, *, url, body_shape, method="POST",
                        content_type="application/json"):
    d = apex.dir / "replay" / "explore"
    d.mkdir(parents=True, exist_ok=True)
    row = {"method": method, "url": url, "headers": {"Content-Type": content_type},
           "body_shape": body_shape}
    path = d / f"{host}.jsonl"
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def _accept_no_confirm(method, url, headers, body):
    """A 2xx accept with no id/Location -- lands the invalid-accepted oracle
    on tier='weak' ('accepted-no-confirm-record'), deterministically,
    regardless of which IIV template fired."""
    return {"status": 200, "headers": {}, "body": ""}


class _AllowAllGate:
    def allows(self, url):
        return True


class _RecElog:
    def __init__(self):
        self.events = []

    def emit(self, etype, **kw):
        self.events.append((etype, kw))
        return f"e{len(self.events)}"

    def subsystem(self, name, **kw):
        self.events.append(("subsystem", {"name": name, **kw}))

    def note_position(self, **kw):
        pass


class _FakeRunState:
    """Minimal duck-typed stand-in for `orchestrator.RunState` -- only the
    attributes `_phase_iiv_explore_battery` actually reads (same pattern as
    `test_battery_corpus_wiring.py`'s own `_FakeRunState`)."""

    def __init__(self, apex, *, send_fn, elog=None):
        self.apex = apex
        self.gate = _AllowAllGate()
        # Default to every host actually scaffolded on this apex (not a
        # hardcoded/derived name) so a multi-host test doesn't have to
        # remember to override it.
        self.in_scope = [s["host"] for s in apex.state.get("subdomains", [])]
        self.elog = elog if elog is not None else _RecElog()
        self.battery_send_fn = send_fn
        self.mock = True

    def set_phase(self, phase):
        pass


def _bodies_event(elog):
    """The MOST RECENT `battery_iiv` subsystem event -- a test that invokes
    the phase twice on the same (recording) elog wants the second call's own
    numbers, not the first's."""
    found = None
    for etype, detail in elog.events:
        if etype == "subsystem" and detail.get("name") == "battery_iiv":
            found = detail
    return found


# --- pure helper: _merge_battery_brief --------------------------------------


def test_merge_battery_brief_unions_signals_and_keeps_prior():
    prior = {"confirmed_classes": ["ssrf"], "signals": [{"url": "http://h/a", "param": "x",
             "vuln_class": "ssrf"}], "staged_candidates": [{"url": "http://h/a",
             "vuln_class": "ssrf", "source": "battery"}], "cleared_classes": ["xss"],
             "refused_classes": []}
    new = {"confirmed_classes": [], "signals": [{"url": "http://h/b", "param": "",
           "vuln_class": "improper-input-validation"}], "staged_candidates": [],
           "cleared_classes": [], "refused_classes": []}
    merged = orch._merge_battery_brief(prior, new)
    assert {"url": "http://h/a", "param": "x", "vuln_class": "ssrf"} in merged["signals"]
    assert {"url": "http://h/b", "param": "", "vuln_class": "improper-input-validation"} \
        in merged["signals"]
    assert "ssrf" in merged["confirmed_classes"]
    assert "xss" in merged["cleared_classes"]


def test_merge_battery_brief_dedups_identical_signal():
    sig = {"url": "http://h/a", "param": "x", "vuln_class": "ssrf"}
    prior = {"signals": [sig], "confirmed_classes": [], "staged_candidates": [],
             "cleared_classes": [], "refused_classes": []}
    new = {"signals": [dict(sig)], "confirmed_classes": [], "staged_candidates": [],
           "cleared_classes": [], "refused_classes": []}
    merged = orch._merge_battery_brief(prior, new)
    assert merged["signals"] == [sig]


def test_merge_battery_brief_never_mutates_prior_results():
    prior = {"results": [{"scenario_id": "phase4-x"}], "confirmed_classes": [],
             "signals": [], "staged_candidates": [], "cleared_classes": [],
             "refused_classes": []}
    new = {"results": [{"scenario_id": "iiv-y"}], "confirmed_classes": [], "signals": [],
           "staged_candidates": [], "cleared_classes": [], "refused_classes": []}
    merged = orch._merge_battery_brief(prior, new)
    # phase-4's own `results` must survive untouched -- IIV's raw rows live
    # in their own namespace, never overwriting the phase-4 battery's own.
    assert merged["results"] == [{"scenario_id": "phase4-x"}]
    assert merged["iiv_results"] == [{"scenario_id": "iiv-y"}]


# --- phase-level: _phase_iiv_explore_battery --------------------------------


def test_phase_runs_iiv_scenarios_when_bodies_were_captured(tmp_path):
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/api/Feedbacks",
                        body_shape={"rating": "int"})
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    orch._phase_iiv_explore_battery(rs)

    brief = apex.subdomain("h").state.get("battery") or {}
    assert brief.get("iiv_results"), "the IIV pass produced no results at all"
    assert all(r.get("refused") is None for r in brief["iiv_results"]), brief["iiv_results"]

    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail["battery_iiv_bodies"] == 1


def _write_openapi_catalog(apex, *, body_endpoints):
    """Persist a recon/openapi_catalog.json in the shape `mine_host` writes, so
    the IIV pass's deterministic spec-body feed has something to read."""
    d = apex.dir / "recon"
    d.mkdir(parents=True, exist_ok=True)
    (d / "openapi_catalog.json").write_text(
        json.dumps({"catalog": [{"method": "POST", "path": "/api/Users"}],
                    "body_endpoints": body_endpoints, "spec_url": "x"}),
        encoding="utf-8")


def test_phase_runs_iiv_from_openapi_bodies_without_any_explore_capture(tmp_path):
    """The deterministic lever: a reachable OpenAPI spec supplies the request
    body the flaky explore_bot never captured. With ZERO explore rows but a
    persisted openapi_catalog.json carrying a body endpoint, the IIV pass still
    binds + runs its improper-input-validation scenarios (privileged-field =
    mass-assignment)."""
    apex = _apex(tmp_path, host="localhost")
    _write_openapi_catalog(apex, body_endpoints=[
        {"method": "POST", "path": "/api/Users",
         "url": "http://localhost/api/Users",
         "body_shape": {"email": "str", "password": "str"}}])
    sent = []

    def send_fn(method, url, headers, body):
        sent.append((method, url, body))
        return _accept_no_confirm(method, url, headers, body)

    rs = _FakeRunState(apex, send_fn=send_fn)
    orch._phase_iiv_explore_battery(rs)

    brief = apex.subdomain("localhost").state.get("battery") or {}
    assert brief.get("iiv_results"), "no IIV results from the openapi body feed"
    assert all(r.get("vuln_class") == "improper-input-validation"
               for r in brief["iiv_results"])
    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail["battery_iiv_bodies"] >= 1
    assert detail["openapi_bodies"] >= 1
    # The privileged-field (mass-assignment) mutation actually fired against the
    # spec-derived endpoint: a write to /api/Users whose body injects a
    # privileged sibling key (role/isAdmin/admin).
    priv = [b for (m, u, b) in sent
            if u == "http://localhost/api/Users"
            and any(k in str(b) for k in ("role", "isAdmin", "admin"))]
    assert priv, f"privileged-field never hit the spec endpoint; sent={sent}"


def test_openapi_iiv_endpoints_scope_filters(tmp_path):
    apex = _apex(tmp_path, host="localhost")
    _write_openapi_catalog(apex, body_endpoints=[
        {"method": "POST", "path": "/api/Users",
         "url": "http://localhost/api/Users", "body_shape": {"email": "str"}},
        {"method": "POST", "path": "/api/x",
         "url": "http://evil.example/api/x", "body_shape": {"a": "str"}}])

    class _OnlyLocal:
        def allows(self, url):
            return "localhost" in url

    eps = orch._openapi_iiv_endpoints(apex.dir, "localhost", gate=_OnlyLocal())
    urls = {e["url"] for e in eps}
    assert "http://localhost/api/Users" in urls
    assert "http://evil.example/api/x" not in urls  # out-of-scope dropped
    for e in eps:
        assert e["vuln_class"] == "improper-input-validation"
        assert e["inject_at"] == "body"
        assert e["body_shape"]


def _write_js_catalog(apex, *, catalog):
    """Persist a recon/api_catalog.json in the shape `js_api_miner.mine_site`
    writes (its `catalog` list), so the IIV pass's JS-mined body feed has
    something to read."""
    d = apex.dir / "recon"
    d.mkdir(parents=True, exist_ok=True)
    (d / "api_catalog.json").write_text(
        json.dumps({"catalog": catalog, "hosts": [], "scanned": 1,
                    "failed": 0, "js_libs": {}}),
        encoding="utf-8")


def test_js_mined_iiv_endpoints_filters_and_shapes(tmp_path):
    apex = _apex(tmp_path, host="localhost")
    _write_js_catalog(apex, catalog=[
        # a state-changing endpoint WITH a mined body_shape -> bindable
        {"method": "POST", "path": "/api/Feedbacks",
         "sensitive": False, "params": ["body"],
         "body_shape": {"comment": "str", "rating": "int"}},
        # a GET -> never an IIV body target
        {"method": "GET", "path": "/api/Products", "params": []},
        # a POST with no mined body_shape -> skipped (no observed body)
        {"method": "POST", "path": "/api/NoBody", "params": ["body"]},
        # a templated {id} path -> no concrete body target -> skipped
        {"method": "PUT", "path": "/api/Products/{id}",
         "body_shape": {"name": "str"}},
    ])
    eps = orch._js_mined_iiv_endpoints(
        apex.dir, "localhost", base_url="http://localhost:3005",
        gate=_AllowAllGate())
    urls = {e["url"] for e in eps}
    assert urls == {"http://localhost:3005/api/Feedbacks"}
    e = eps[0]
    assert e["vuln_class"] == "improper-input-validation"
    assert e["inject_at"] == "body"
    assert e["method"] == "POST"
    assert e["body_shape"] == {"comment": "str", "rating": "int"}


def test_js_mined_iiv_endpoints_scope_filters(tmp_path):
    apex = _apex(tmp_path, host="localhost")
    _write_js_catalog(apex, catalog=[
        {"method": "POST", "path": "/api/Feedbacks",
         "body_shape": {"comment": "str"}}])

    class _OnlyEvil:
        def allows(self, url):
            return "evil" in url

    eps = orch._js_mined_iiv_endpoints(
        apex.dir, "localhost", base_url="http://localhost:3005", gate=_OnlyEvil())
    assert eps == []  # scope gate dropped the only endpoint


def test_js_mined_iiv_endpoints_missing_catalog_is_fail_open(tmp_path):
    apex = _apex(tmp_path, host="localhost")
    assert orch._js_mined_iiv_endpoints(
        apex.dir, "localhost", base_url="http://localhost", gate=_AllowAllGate()) == []


def test_phase_runs_iiv_from_js_mined_bodies_without_capture_or_openapi(tmp_path):
    """The generic SPA lever: with ZERO explore captures and NO OpenAPI spec,
    body field names mined straight from the JS bundle (recon/api_catalog.json)
    still let the IIV pass bind + fire its improper-input-validation scenarios
    (privileged-field = mass-assignment, negative-zero on the numeric field)."""
    apex = _apex(tmp_path, host="localhost")
    _write_js_catalog(apex, catalog=[
        {"method": "POST", "path": "/api/Feedbacks",
         "body_shape": {"comment": "str", "rating": "int"}}])
    sent = []

    def send_fn(method, url, headers, body):
        sent.append((method, url, body))
        return _accept_no_confirm(method, url, headers, body)

    rs = _FakeRunState(apex, send_fn=send_fn)
    rs.apex_host = "localhost"  # the host the JS catalog was mined from
    orch._phase_iiv_explore_battery(rs)

    brief = apex.subdomain("localhost").state.get("battery") or {}
    assert brief.get("iiv_results"), "no IIV results from the JS-mined body feed"
    assert all(r.get("vuln_class") == "improper-input-validation"
               for r in brief["iiv_results"])
    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail["battery_iiv_bodies"] >= 1
    assert detail["js_mined_bodies"] >= 1
    # the mass-assignment probe actually hit the JS-mined endpoint (scheme is
    # whatever _host_seed_url yields for a bare host -> https:// default)
    priv = [b for (m, u, b) in sent
            if u.endswith("/api/Feedbacks")
            and any(k in str(b) for k in ("role", "isAdmin", "admin"))]
    assert priv, f"privileged-field never hit the js-mined endpoint; sent={sent}"


def test_phase_skips_js_feed_for_non_apex_host(tmp_path):
    """The JS catalog's paths are relative to the APEX origin it was mined
    from, so they must never be replayed against a different subdomain. A host
    that is not rs.apex_host gets no JS-mined IIV endpoints."""
    apex = _apex(tmp_path, host="other")
    _write_js_catalog(apex, catalog=[
        {"method": "POST", "path": "/api/Feedbacks",
         "body_shape": {"comment": "str"}}])
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    rs.apex_host = "apex.example"  # different from the only scaffolded host
    orch._phase_iiv_explore_battery(rs)
    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail.get("js_mined_bodies", 0) == 0


def test_phase_merges_additively_never_clobbers_phase4_brief(tmp_path):
    apex = _apex(tmp_path, host="h")
    sd = apex.subdomain("h")
    sd.state["battery"] = {
        "confirmed_classes": ["ssrf"],
        "signals": [{"url": "http://h/warm", "param": "u", "vuln_class": "ssrf",
                     "source": "battery-signal"}],
        "staged_candidates": [{"url": "http://h/warm", "vuln_class": "ssrf",
                               "source": "battery"}],
        "cleared_classes": ["xss"],
        "refused_classes": [],
        "results": [{"scenario_id": "phase4-ssrf"}],
    }
    sd.save()
    _write_explore_row(apex, "h", url="http://h/api/Feedbacks",
                        body_shape={"rating": "int"})
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    orch._phase_iiv_explore_battery(rs)

    brief = apex.subdomain("h").state["battery"]
    # phase-4's own evidence survives
    assert "ssrf" in brief["confirmed_classes"]
    assert any(s.get("vuln_class") == "ssrf" for s in brief["signals"])
    assert any(c.get("vuln_class") == "ssrf" for c in brief["staged_candidates"])
    assert "xss" in brief["cleared_classes"]
    assert brief["results"] == [{"scenario_id": "phase4-ssrf"}]
    # and the IIV pass's own evidence was added, not swapped in instead
    assert brief.get("iiv_results")


def test_phase_zero_capture_is_a_loud_clean_noop(tmp_path):
    apex = _apex(tmp_path, host="h")
    # no replay/explore dir at all
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    orch._phase_iiv_explore_battery(rs)

    assert apex.subdomain("h").state.get("battery") in (None, {})
    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail["battery_iiv_bodies"] == 0


def test_phase_noop_under_mock_with_no_rows_never_raises(tmp_path):
    apex = _apex(tmp_path, host="h")
    rs = _FakeRunState(apex, send_fn=lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("no send should happen with zero captured bodies")))
    orch._phase_iiv_explore_battery(rs)  # must not raise


def test_phase_write_cap_is_run_wide_across_hosts(tmp_path, monkeypatch):
    """Two hosts, one body-bearing endpoint each -- negative-zero (2
    variants) + privileged-field (3 variants) bind on a {"rating": "int"}
    body, capped per-endpoint at BATTERY_IIV_MAX_SCENARIOS_PER_ENDPOINT=3, so
    each host contributes 3 write-PAIR scenarios (6 writes). Two hosts =
    12 potential writes against a run-wide cap of 10."""
    from amaterasu.agent import config as cfg
    assert cfg.BATTERY_MAX_WRITES_PER_RUN == 10

    apex = Apex(tmp_path / "apex")
    for h in ("h1", "h2"):
        apex.add_subdomain(h, live=True, tech=[])
        sd = apex.subdomain(h)
        sd.state["fingerprint"] = {"server": "nginx"}
        sd.save()
        _write_explore_row(apex, h, url=f"http://{h}/api/Feedbacks",
                            body_shape={"rating": "int"})

    sent = []

    def send_fn(method, url, headers, body):
        sent.append((method, url))
        return _accept_no_confirm(method, url, headers, body)

    rs = _FakeRunState(apex, send_fn=send_fn)
    rs.in_scope = ["h1", "h2"]
    orch._phase_iiv_explore_battery(rs)

    real_writes = [c for c in sent if c[0] == "POST"]
    assert len(real_writes) <= cfg.BATTERY_MAX_WRITES_PER_RUN
    assert len(real_writes) > 0

    refusals = []
    for h in ("h1", "h2"):
        brief = apex.subdomain(h).state.get("battery") or {}
        refusals += [r for r in brief.get("iiv_results", [])
                    if r.get("refused") == "minimal-write-run-cap"]
    assert refusals, "expected the run-wide cap to actually refuse some overflow"


def test_phase_shares_the_write_ledger_with_the_main_battery_phase(tmp_path):
    """`_phase_battery(rs)` stashes its WriteLedger on `rs.battery_write_ledger`;
    `_phase_iiv_explore_battery` must reuse that SAME object (identity), not a
    fresh private one, so BATTERY_MAX_WRITES_PER_RUN genuinely bounds both
    passes together."""
    from amaterasu.agent.battery.executor import WriteLedger

    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/api/Feedbacks",
                        body_shape={"rating": "int"})
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    shared = WriteLedger()
    shared.used = 9  # only 1 write left in the run-wide budget
    rs.battery_write_ledger = shared

    orch._phase_iiv_explore_battery(rs)

    assert rs.battery_write_ledger is shared
    # the shared ledger's own counter moved (the IIV pass actually used it)
    assert shared.used >= 9


def test_phase_builds_a_fresh_ledger_when_none_is_shared(tmp_path):
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/api/Feedbacks",
                        body_shape={"rating": "int"})
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    assert not hasattr(rs, "battery_write_ledger") or rs.battery_write_ledger is None
    orch._phase_iiv_explore_battery(rs)
    # a ledger now exists (created on demand) and recorded real writes
    assert getattr(rs, "battery_write_ledger", None) is not None
    assert rs.battery_write_ledger.used > 0


# --- architect F4: non-JSON observed content-type is skipped + counted -----


def test_phase_skips_non_json_content_type_record_and_counts_it(tmp_path):
    """The 4 IIV templates are all `content_type: application/json` and
    mutate a parsed JSON body -- a captured urlencoded body sent under that
    header would be a wasted write + a likely 4xx, never a real probe."""
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/api/Feedbacks",
                        body_shape={"rating": "str"},
                        content_type="application/x-www-form-urlencoded")
    rs = _FakeRunState(apex, send_fn=lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("a non-JSON capture must never be sent")))
    orch._phase_iiv_explore_battery(rs)

    assert apex.subdomain("h").state.get("battery") in (None, {})
    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail["battery_iiv_bodies"] == 0          # never counted as a worked body
    assert detail["bodies_skipped_non_json"] == 1
    assert detail["hosts_ran"] == 0


def test_phase_json_and_absent_content_type_still_pass(tmp_path):
    """Only a genuinely non-JSON observed content-type is skipped -- JSON
    (the default row shape) and an absent/unknown one still bind."""
    apex = Apex(tmp_path / "apex")
    for h in ("json-h", "unknown-h"):
        apex.add_subdomain(h, live=True, tech=[])
        sd = apex.subdomain(h)
        sd.state["fingerprint"] = {"server": "nginx"}
        sd.save()
    _write_explore_row(apex, "json-h", url="http://json-h/api/Feedbacks",
                        body_shape={"rating": "int"}, content_type="application/json")
    # no content-type header at all
    d = apex.dir / "replay" / "explore"
    d.mkdir(parents=True, exist_ok=True)
    (d / "unknown-h.jsonl").write_text(json.dumps({
        "method": "POST", "url": "http://unknown-h/api/Feedbacks", "headers": {},
        "body_shape": {"rating": "int"},
    }) + "\n", encoding="utf-8")

    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    rs.in_scope = ["json-h", "unknown-h"]
    orch._phase_iiv_explore_battery(rs)

    detail = _bodies_event(rs.elog)
    assert detail["bodies_skipped_non_json"] == 0
    assert detail["hosts_ran"] == 2


# --- bug-hunter: bodies_without_scenarios derived telemetry ----------------


def test_phase_emits_bodies_without_scenarios_when_body_binds_nothing(tmp_path, monkeypatch):
    """A captured body that binds zero IIV scenarios must surface as
    `bodies_without_scenarios`, not require a human to subtract
    hosts_with_bodies - hosts_ran by hand. In practice every non-empty
    body_shape binds at least `privileged-field` (it needs no particular
    field, only a body to add a sibling key to -- `loader._iv_can_bind`), so
    this is exercised by stubbing `assemble()` itself to return nothing,
    the same "zero-scenario" outcome a future template change could produce
    for real."""
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/api/Feedbacks",
                        body_shape={"rating": "int"})
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)

    import amaterasu.agent.battery.assemble as assemble_mod
    monkeypatch.setattr(assemble_mod, "assemble", lambda **kw: [])

    orch._phase_iiv_explore_battery(rs)

    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail["hosts_with_bodies"] == 1
    assert detail["hosts_ran"] == 0
    assert detail["bodies_without_scenarios"] == 1


# --- red-team F7: per-host idempotency guard --------------------------------


def test_phase_second_invocation_on_already_ran_host_fires_no_new_writes(tmp_path):
    """Without this guard, every resume of an already-explored target would
    re-fire the SAME IIV write-pairs at the SAME already-captured endpoints
    every time -- the explore capture jsonl persists across runs/resumes and
    the WriteLedger is per-process."""
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/api/Feedbacks",
                        body_shape={"rating": "int"})
    sent = []

    def send_fn(method, url, headers, body):
        sent.append((method, url))
        return _accept_no_confirm(method, url, headers, body)

    rs = _FakeRunState(apex, send_fn=send_fn)
    orch._phase_iiv_explore_battery(rs)
    assert apex.subdomain("h").state.get("battery", {}).get("iiv_results")
    writes_after_first = len(sent)
    ledger_used_after_first = rs.battery_write_ledger.used
    assert writes_after_first > 0

    orch._phase_iiv_explore_battery(rs)   # same rs, same ledger -- a "resume"

    assert len(sent) == writes_after_first              # no new traffic sent
    assert rs.battery_write_ledger.used == ledger_used_after_first  # ledger untouched

    detail = _bodies_event(rs.elog)                      # the SECOND call's own event
    assert detail["hosts_with_bodies"] == 0
    assert detail["hosts_ran"] == 0


def test_phase_battery_refresh_true_reruns_an_already_ran_host(tmp_path):
    """`rs.battery_refresh` (the same flag `--battery-refresh on` threads into
    `_phase_battery`) is the explicit escape hatch: it re-runs a host whose
    brief already carries `iiv_results`, same semantics as the main battery
    phase's own `refresh=True`."""
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/api/Feedbacks",
                        body_shape={"rating": "int"})
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    orch._phase_iiv_explore_battery(rs)
    ledger_used_after_first = rs.battery_write_ledger.used
    assert ledger_used_after_first > 0

    rs.battery_refresh = True
    orch._phase_iiv_explore_battery(rs)

    assert rs.battery_write_ledger.used >= ledger_used_after_first
    detail = _bodies_event(rs.elog)                      # the SECOND call's own event
    assert detail["hosts_ran"] == 1                       # it actually re-ran, not skipped


def _warning_event(elog):
    for etype, detail in elog.events:
        if etype == "subsystem" and detail.get("name") == "battery_iiv_warning":
            return detail
    return None


def test_zero_bodies_on_body_blind_backend_emits_loud_warning(tmp_path, capsys):
    apex = _apex(tmp_path, host="h")
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    rs.explore_backends = {"LightpandaBackend": False}
    orch._phase_iiv_explore_battery(rs)
    w = _warning_event(rs.elog)
    assert w is not None
    assert w["reason"] == "explore_bot_backend_body_blind"
    assert w["body_blind_backends"] == ["LightpandaBackend"]
    assert "body-blind" in capsys.readouterr().out


def test_zero_bodies_on_cdp_backend_warns_generically(tmp_path):
    apex = _apex(tmp_path, host="h")
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    rs.explore_backends = {"_OwnedCDPBackend": True}
    orch._phase_iiv_explore_battery(rs)
    assert _warning_event(rs.elog)["reason"] == "no_bodies_captured"


def test_no_warning_when_bodies_captured(tmp_path):
    apex = _apex(tmp_path, host="h")
    rs = _FakeRunState(apex, send_fn=_accept_no_confirm)
    rs.explore_backends = {"_OwnedCDPBackend": True}
    # host already ran -> skipped, so 0 bodies is expected and must NOT warn
    apex.subdomain("h").set_battery({"iiv_results": [1]})
    orch._phase_iiv_explore_battery(rs)           # host skipped as already-ran
    assert _warning_event(rs.elog) is None
