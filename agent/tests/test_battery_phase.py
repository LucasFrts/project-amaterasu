"""Battery phase (pre-hunt, seed-only) — writes the brief the hunt reads."""

from amaterasu.agent import orchestrator as orch
from amaterasu.agent.battery.oracle import OracleResult
from amaterasu.agent.blackboard import Apex


def _apex(tmp_path, host="h"):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain(host, live=True, tech=[])
    sd = apex.subdomain(host)
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.state["surface"] = [{"url": "http://h/s?q=1", "param": "q", "vuln_class": "xss"}]
    sd.state["suspected"] = [{"vuln_class": "xss", "confidence": 0.8}]
    sd.save()
    return apex


def _reflect(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": f"<div><script>{url}</script></div>"}


def _benign(method, url, headers, body):
    # A real, judgeable 200 app response with no reflection/signature hit --
    # genuinely clean, not a dead/near-empty 404 (which the oracle's own
    # judgeability gate now correctly refuses as unjudgeable, R4(c), rather
    # than reads as a confirmed negative -- this fixture tests the latter).
    return {"status": 200, "headers": {},
           "body": "<html><body>Welcome to the app home page, nothing"
                   " matched your search query here.</body></html>"}


def test_run_battery_writes_brief(tmp_path):
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_reflect)
    assert "xss" in brief["confirmed_classes"]
    assert brief["staged_candidates"]
    # persisted to state for the hunt to read
    assert apex.subdomain("h").state["battery"]["confirmed_classes"]


def test_run_battery_clears_class_when_no_hit(tmp_path):
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_benign)
    assert "xss" not in brief["confirmed_classes"]
    assert "xss" in brief["cleared_classes"]


# --- R9: a fully-refused class must not be reported as cleared -----------

def test_a_class_whose_every_scenario_was_refused_is_not_cleared():
    """Every result row for 'ssrf' was refused (payload-gate/scope denial)
    before the oracle ever ran -- it must land in refused_classes ('we
    never actually tested this'), never cleared_classes ('we tested it and
    it's clean'). _battery_brief previously added EVERY result's class to
    `ran`, including refused rows, so a fully-refused class silently
    cleared."""
    results = [
        {"vuln_class": "ssrf", "tier": "none", "refused": "payload-gate",
         "oracle": OracleResult(hit=False, tier="none", otype="diff"),
         "request": {"url": "http://h/a"}},
        {"vuln_class": "ssrf", "tier": "none", "refused": "out-of-scope",
         "oracle": OracleResult(hit=False, tier="none", otype="diff"),
         "request": {"url": "http://h/b"}},
    ]
    brief = orch._battery_brief(results)
    assert "ssrf" not in brief["cleared_classes"]
    assert "ssrf" in brief["refused_classes"]


def test_a_not_judgeable_only_class_is_refused_not_cleared():
    """Same shape, the OTHER unjudged-row cause: every result for 'xss'
    was refused by the oracle's own judgeability gate (dead/archive URL),
    never actually scored -- must also land in refused_classes."""
    results = [
        {"vuln_class": "xss", "tier": "none",
         "oracle": OracleResult(hit=False, tier="none", otype="reflection",
                                evidence={"why": "not-judgeable:404-empty"}),
         "request": {"url": "http://h/a"}},
    ]
    brief = orch._battery_brief(results)
    assert "xss" not in brief["cleared_classes"]
    assert "xss" in brief["refused_classes"]


def test_a_class_with_a_real_judged_negative_is_still_cleared():
    """The positive case: a class whose oracle genuinely ran and found
    nothing (no refused, no not-judgeable marker) still clears -- R9 must
    not turn every negative into 'untested'."""
    results = [
        {"vuln_class": "sqli", "tier": "none",
         "oracle": OracleResult(hit=False, tier="none", otype="sql-error"),
         "request": {"url": "http://h/a"}},
    ]
    brief = orch._battery_brief(results)
    assert "sqli" in brief["cleared_classes"]
    assert "sqli" not in brief.get("refused_classes", [])


def test_a_class_with_a_mix_of_refused_and_judged_rows_is_not_refused():
    """A class where SOME scenarios were refused but at least one really
    ran is not 'refused' (it genuinely has a verdict) -- refused_classes is
    only for a class with ZERO real verdicts."""
    results = [
        {"vuln_class": "lfi", "tier": "none", "refused": "payload-gate",
         "oracle": OracleResult(hit=False, tier="none", otype="diff"),
         "request": {"url": "http://h/a"}},
        {"vuln_class": "lfi", "tier": "none",
         "oracle": OracleResult(hit=False, tier="none", otype="diff"),
         "request": {"url": "http://h/b"}},
    ]
    brief = orch._battery_brief(results)
    assert "lfi" in brief["cleared_classes"]
    assert "lfi" not in brief["refused_classes"]


def test_battery_phase_idempotent_on_resume(tmp_path):
    apex = _apex(tmp_path)
    n1 = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect)
    assert n1 == 1
    # second entry: host already battered -> skipped, no duplicate work
    n2 = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect)
    assert n2 == 0
    assert apex.subdomain("h").state["battery"]["confirmed_classes"] == ["xss"]


def test_battery_phase_refresh_reruns_and_replaces_brief(tmp_path):
    apex = _apex(tmp_path)
    n1 = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect)
    assert n1 == 1
    n_results_first = len(apex.subdomain("h").state["battery"]["results"])
    n2 = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect, refresh=True)
    assert n2 == 1
    brief = apex.subdomain("h").state["battery"]
    # replaced wholesale, not appended/merged: same count, not grown
    assert len(brief["results"]) == n_results_first


# --- Wave-1 review finding 7: elog must thread live through _run_battery ---

class _RecElog:
    def __init__(self):
        self.events = []

    def emit(self, etype, **kw):
        self.events.append((etype, kw))

    def subsystem(self, name, **kw):
        self.events.append(("subsystem", {"name": name, **kw}))


def test_battery_phase_threads_elog_into_executor_run(tmp_path, monkeypatch):
    """`_run_battery`'s own `battery_run(...)` call used to omit `elog=`
    entirely, so `battery_minimal_write` could never fire in a real run even
    though `executor.run` supports it -- pin that `_battery_phase` ->
    `_run_battery` -> `executor.run` actually threads the SAME elog object
    through, live, by spying on `executor.run` directly (no real
    minimal-write template is wired yet -- Task 3 -- so this pins the wiring
    without depending on one existing)."""
    apex = _apex(tmp_path)
    captured = {}

    def _spy_run(scenarios, *, send_fn, in_scope, max_scenarios, elog=None, **kw):
        captured["elog"] = elog
        return []

    monkeypatch.setattr("amaterasu.agent.battery.executor.run", _spy_run)
    elog = _RecElog()
    orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect, elog=elog)
    assert captured["elog"] is elog


def test_run_battery_threads_elog_into_executor_run_directly(tmp_path, monkeypatch):
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    captured = {}

    def _spy_run(scenarios, *, send_fn, in_scope, max_scenarios, elog=None, **kw):
        captured["elog"] = elog
        return []

    monkeypatch.setattr("amaterasu.agent.battery.executor.run", _spy_run)
    elog = _RecElog()
    orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_reflect, elog=elog)
    assert captured["elog"] is elog


def test_refresh_does_not_duplicate_surface_leads(tmp_path):
    # exercise the real add_surface dedup (agent/blackboard.py:42-50) that
    # _battery_signals_to_surface relies on, since _battery_phase/_run_battery
    # themselves never call add_surface.
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    sd.state["battery"] = {"signals": [{"url": "http://h/warm?x=1", "param": "x",
                                         "vuln_class": "ssrf", "oracle_type": "warm"}]}
    sd.save()
    first = orch._battery_signals_to_surface(sd)
    assert first  # actually promoted a lead
    before = len(sd.state.get("surface", []))
    second = orch._battery_signals_to_surface(sd)
    assert second  # same signal, still returned (promotion attempted again)
    assert len(sd.state.get("surface", [])) == before  # but not duplicated


def test_battery_write_cap_is_run_wide_across_hosts(tmp_path, monkeypatch):
    """Wave-1 adjudication A.2: `_battery_phase` calls the executor once per
    host; before the shared WriteLedger each call reset its own counter, so
    BATTERY_MAX_WRITES_PER_RUN (10) really meant 10 x hosts. Two hosts x 7
    write scenarios each must produce at most 10 REAL writes in total, and
    the overflow is refused `minimal-write-run-cap`."""
    from amaterasu.agent import config as cfg
    from amaterasu.agent.battery import assemble as assemble_mod
    from amaterasu.agent.battery.executor import Scenario
    from amaterasu.agent.battery.oracle import OracleSpec

    apex = Apex(tmp_path / "apex")
    for h in ("h1", "h2"):
        apex.add_subdomain(h, live=True, tech=[])

    def fake_assemble(*, host, **kw):
        h = host.split("//")[-1]
        return [Scenario(template_id=f"w-{h}-{i}", vuln_class="improper-input-validation",
                         tier="weak", method="POST", url=f"{host}/api/R{i}",
                         inject_at="body", payload="{}", content_type="application/json",
                         oracle=OracleSpec(type="diff"), safety="minimal-write")
                for i in range(7)]

    monkeypatch.setattr(assemble_mod, "assemble", fake_assemble)
    sent_writes = []

    def send_fn(method, url, headers, body):
        sent_writes.append((method, url))
        return {"status": 200, "headers": {}, "body": "<html><body>ok created record</body></html>"}

    ran = orch._battery_phase(apex, in_scope=["h1", "h2"], send_fn=send_fn)
    assert ran == 2
    assert cfg.BATTERY_MAX_WRITES_PER_RUN == 10
    assert len([c for c in sent_writes if c[0] == "POST"]) == cfg.BATTERY_MAX_WRITES_PER_RUN  # NOT 14
    rows = [r for h in ("h1", "h2") for r in apex.subdomain(h).state["battery"]["results"]]
    assert sum(1 for r in rows if r.get("refused") == "minimal-write-run-cap") == 4
