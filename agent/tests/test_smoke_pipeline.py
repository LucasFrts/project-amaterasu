"""Live-wiring smoke: drive the REAL run() (real default vpn_check_fn built by
egress_guard, real _build_runner_fn-style runner injection, real phase machine +
gates) with ONLY the lowest network primitives faked. This is the harness that
would have caught C1 — it does NOT inject vpn_check_fn."""
import pathlib
import tempfile

import pytest

from amaterasu.agent import egress_guard, orchestrator
from amaterasu.agent.memory.writer import NullMemoryWriter
from amaterasu.agent.provider import FakeProvider


@pytest.fixture(autouse=True)
def _reachable_by_default(monkeypatch):
    """S0 (Task 3): the hunt loop fires a real GET (host_budget.probe_reachable)
    before a host's first lead, via replay_mod.build_send_fn() unless the run()
    call injects reachability_send_fn itself. This file's tests pre-seed
    apex.state["subdomains"] directly (Apex.add_subdomain) rather than through
    phases=["recon"], and run with no egress proxy up, so the real probe would
    fail-closed and abandon every host before any hunt runs. Default the probe to
    reachable everywhere; a test that wants to exercise unreachable behavior
    passes its own reachability_send_fn explicitly and this fixture no longer
    matters to it."""
    from amaterasu.agent import replay as replay_mod
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))


class _Res:
    def __init__(self, out=""):
        self.stdout = out


def _runner_fn(tool, target):
    # subfinder yields one in-scope host; everything else is empty.
    return _Res("api.acme.com\n") if tool == "subfinder" else _Res("")


def _fake_http_get(real_ip, vpn_ip):
    # proxy=None -> real IP; proxy set -> exit IP seen through the tier.
    def _get(url, *, proxy=None, timeout=5.0):
        return real_ip if proxy is None else vpn_ip
    return _get


def _fake_docker_exec(returncode, vpn_ip):
    # The proxy-tier egress check now docker-execs INSIDE the arsenal container:
    #   ["docker","exec",C,"true"]            -> reachability  (returncode)
    #   ["docker","exec",C,"curl",...,echo]   -> exit IP       (stdout = vpn_ip)
    def _run(argv, *a, **k):
        class _P:
            pass
        p = _P()
        p.returncode = returncode
        p.stdout = vpn_ip if "curl" in argv else ""
        p.stderr = ""
        return p
    return _run


def _run_once(monkeypatch, *, nc_rc, real_ip, vpn_ip):
    monkeypatch.setattr(egress_guard, "_http_get", _fake_http_get(real_ip, vpn_ip))
    monkeypatch.setattr(egress_guard.subprocess, "run",
                        _fake_docker_exec(nc_rc, vpn_ip))
    with tempfile.TemporaryDirectory() as d:
        return orchestrator.run(
            "acme.com", in_scope=["*.acme.com"], base=pathlib.Path(d),
            provider=FakeProvider([]), runner_fn=_runner_fn,
            query_fn=lambda t: [], phases=["recon", "fingerprint"],
            egress="proxy",   # no vpn_check_fn -> real egress_guard path
            memory_writer=NullMemoryWriter())   # no-network: no real embedder/chroma


def test_smoke_healthy_egress_discovers_hosts(monkeypatch):
    apex = _run_once(monkeypatch, nc_rc=0, real_ip="1.1.1.1", vpn_ip="9.9.9.9")
    hosts = [s["host"] for s in apex.state["subdomains"]]
    assert "api.acme.com" in hosts        # recon ran: reachable + exit != real


def test_smoke_unreachable_egress_skips_recon(monkeypatch):
    apex = _run_once(monkeypatch, nc_rc=1, real_ip="1.1.1.1", vpn_ip="9.9.9.9")
    assert apex.state["subdomains"] == []  # gate tripped: unreachable


def test_smoke_leaking_egress_skips_recon(monkeypatch):
    # nc succeeds (reachable) but exit IP == real IP -> leak -> gate must trip.
    apex = _run_once(monkeypatch, nc_rc=0, real_ip="1.1.1.1", vpn_ip="1.1.1.1")
    assert apex.state["subdomains"] == []  # proves the LEAK check is wired, not just reachability


# ---------------------------------------------------------------------------
# Task 7: gate candidates, enqueue pivots, record probe memory
# ---------------------------------------------------------------------------
import pytest
from amaterasu.agent.blackboard import Apex as _Apex

_HOST = "api.test.com"
_APEX = "test.com"
_IN_SCOPE = ["*.test.com"]


@pytest.fixture
def run_pipeline(monkeypatch, tmp_path):
    """Thin harness: one pre-seeded in-scope host, injected FakeProvider,
    hunt+validate phases only. Returns apex with _provider_calls attached."""
    # Pinned to width=1: FakeProvider is a single shared response QUEUE scripted
    # for a strict hunt-then-validate lock-step; at width>1 always-on baseline
    # leads share the wave with the seeded lead and race the same queue
    # non-deterministically — a test-fixture artifact, not a real concurrency
    # bug (real providers are independent calls, not a shared local list).
    monkeypatch.setattr(orchestrator, "HUNT_WAVE_WIDTH", 1)
    def _run(hunt_reply=None, hunt_replies=None, validate_reply=None):
        # Pre-seed apex state so the hunt phase finds a subdomain without recon.
        pre = _Apex(tmp_path / _APEX)
        pre.add_subdomain(_HOST, live=True, tech=[], tier="core")
        pre.save()

        # payload_smith (the seed lead below is "ssrf", a PAYLOAD_CLASSES member ->
        # the forge dispatches once before the FIRST hunt call; empty scenarios
        # keep every hunt body in this lock-step queue byte-for-byte as scripted).
        replies = ['```json\n[]\n```']
        if hunt_replies:
            for r in hunt_replies:
                replies.append(r.replace("HOST", _HOST))
        elif hunt_reply:
            replies.append(hunt_reply.replace("HOST", _HOST))
        if validate_reply:
            replies.append(validate_reply)

        provider = FakeProvider(replies)
        seed = [{"url": f"https://{_HOST}/", "param": "", "vuln_class": "ssrf", "impact_tier": 0}]

        apex = orchestrator.run(
            _APEX, in_scope=_IN_SCOPE,
            base=tmp_path,
            provider=provider,
            runner_fn=lambda t, x: _Res(),
            query_fn=lambda t: [],
            seed_surface=seed,
            phases=["hunt", "validate"],
            max_hunts=4,
            memory_writer=NullMemoryWriter(),
        )
        apex._provider_calls = provider.calls
        return apex
    return _run


def test_candidate_without_probe_is_demoted(run_pipeline):
    # hunt returns a candidate with NO request/response → must NOT be confirmed,
    # must land in hypotheses, validate must not run on it.
    apex = run_pipeline(hunt_reply='```json\n[{"vuln_class":"ssrf","poc":"x"}]\n```')
    sd = apex.subdomain(apex.state["subdomains"][0]["host"])
    assert sd.state["candidates"] == []          # gate blocked promotion
    assert sd.state["hypotheses"]                # logged instead
    assert apex.state["confirmed"] == []
    assert sd.state.get("probe_memory")          # every processed candidate is recorded


def test_candidate_with_probe_is_promoted(run_pipeline):
    cand = ('[{"vuln_class":"ssrf","poc":"x",'
            '"request":"GET / HTTP/1.1\\nHost: HOST\\n\\n","response":"HTTP/1.1 200"}]')
    apex = run_pipeline(hunt_reply=f'```json\n{cand}\n```',
                        validate_reply='```json\n{"confirmed":true,"severity":"high","poc":"x"}\n```')
    sd = apex.subdomain(apex.state["subdomains"][0]["host"])
    assert sd.state["candidates"]                # gate passed
    assert sd.state["confirmed"]


def test_agent_pivot_is_enqueued_and_hunted(run_pipeline):
    # first hunt emits a pivot; the pivot must be hunted (FakeProvider receives a
    # second hunt prompt referencing the pivot url), bounded by depth cap.
    apex = run_pipeline(hunt_replies=[
        '```json\n{"pivots":[{"url":"https://HOST/x","param":"id","vuln_class":"idor","why":"n"}]}\n```',
        '```json\n[]\n```'])
    prompts = apex._provider_calls           # helper exposes FakeProvider.calls
    # Filter to hunt-role prompts via the dispatch marker injected by run_agent
    # ("# ROLE: hunt\n") so we confirm the pivot was dispatched AS a hunt call,
    # not merely mentioned in a validate/senior/report prompt.
    hunt_prompts = [p for p in prompts if "# ROLE: hunt\n" in p]
    assert any("/x" in p for p in hunt_prompts)


# ---------------------------------------------------------------------------
# Task 8: per-host probe-memory injection + analyst dedup
# ---------------------------------------------------------------------------

def test_probe_memory_accepted_but_not_rendered():
    # Retrieval-first (slice-2 t4): probe_memory is still accepted in the
    # signature (call-site compat) but is no longer dumped into the prompt —
    # the hunter pulls prior-probe context itself via mcp__memory__recall.
    from amaterasu.agent import orchestrator as orch
    mem = [{"param": "u", "vuln_class": "ssrf", "observed": "302 to localhost", "verdict": "hypothesis"}]
    body = orch._hunt_body({"url": "https://h/x", "vuln_class": "ssrf", "param": "u"},
                           probe_memory=mem)
    assert "ALREADY PROBED ON THIS HOST" not in body
    assert "302 to localhost" not in body
    assert "mcp__memory__recall" in body


def test_probe_memory_empty_no_block():
    from amaterasu.agent import orchestrator as orch
    body = orch._hunt_body({"url": "https://h/x", "vuln_class": "ssrf"}, probe_memory=[])
    assert "ALREADY PROBED" not in body


# ---------------------------------------------------------------------------
# Critical #1 regression: forced-consult re-hunt evidence gate
# ---------------------------------------------------------------------------

def test_forced_consult_rehunt_evidence_less_rc_not_confirmed(monkeypatch, tmp_path):
    """Evidence-less candidate returned by a forced-consult re-hunt must be gated
    to hypothesis — NOT promoted to confirmed.

    Pipeline sequence:
      1. hunt  -> rce WITH request+response   -> gate passes -> add_candidate
      2. validate -> {"confirmed": false}     -> rejected -> forced consult triggers
      3. senior -> advice dict                -> cached
      4. re-hunt (after senior advice) -> rce WITHOUT request/response
      5. validate for rc -> {"confirmed": true} -> would confirm if gate absent

    Before fix: step-4 rc bypasses gate -> confirmed (BUG).
    After fix:  step-4 rc hits gate     -> hypothesis, confirmed == [] (CORRECT).
    """
    from amaterasu.agent.blackboard import Apex as _Apex
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent import orchestrator

    HOST = "forced.test.com"
    APEX_HOST = "test.com"
    IN_SCOPE = ["*.test.com"]

    # Pre-seed one live subdomain so hunt runs without recon.
    pre = _Apex(tmp_path / APEX_HOST)
    pre.add_subdomain(HOST, live=True, tech=[], tier="core")
    pre.save()

    # Canned replies — FakeProvider pops from front on each .complete() call.
    hunt1 = (
        f'```json\n[{{"vuln_class":"rce","poc":"x",'
        f'"request":"GET / HTTP/1.1\\nHost: {HOST}\\n\\n",'
        f'"response":"HTTP/1.1 200 uid=0"}}]\n```'
    )
    validate1 = '```json\n{"confirmed":false,"severity":"critical","poc":""}\n```'
    senior_advice = '```json\n{"assessment":"try ;id;","next_step":"add semicolon"}\n```'
    rehunt_no_evidence = '```json\n[{"vuln_class":"rce","poc":"y"}]\n```'
    validate2 = '```json\n{"confirmed":true,"severity":"critical","poc":"y"}\n```'
    # payload_smith (the seed below is "rce", a PAYLOAD_CLASSES member -> the forge
    # dispatches once before the FIRST hunt call; empty scenarios keep the 5-step
    # story below byte-for-byte as scripted). The forced-consult re-hunt (step 4)
    # bypasses the forge entirely — _run_consult calls run_agent("hunt", ...)
    # directly, not through _hunt_one_lead/_forge_scenarios — so no second forge
    # dispatch is consumed there.
    forge_empty = '```json\n[]\n```'

    provider = FakeProvider(
        [forge_empty, hunt1, validate1, senior_advice, rehunt_no_evidence, validate2])

    seed = [{"url": f"https://{HOST}/", "param": "cmd", "vuln_class": "rce",
             "impact_tier": 0}]

    # Pinned to width=1: a shared-queue FakeProvider scripted for a strict 5-step
    # lock-step (hunt -> validate -> consult -> rehunt -> validate) races against
    # always-on baseline leads sharing the wave at width>1 (see run_pipeline
    # fixture above / test_run_mock_end_to_end in test_orchestrator.py).
    monkeypatch.setattr(orchestrator, "HUNT_WAVE_WIDTH", 1)
    apex = orchestrator.run(
        APEX_HOST, in_scope=IN_SCOPE,
        base=tmp_path,
        provider=provider,
        runner_fn=lambda t, x: type("R", (), {"stdout": ""})(),
        query_fn=lambda t: [],
        seed_surface=seed,
        phases=["hunt", "validate"],
        max_hunts=4,
        memory_writer=NullMemoryWriter(),
    )

    sd = apex.subdomain(HOST)
    # Evidence-less rc from forced re-hunt must NOT reach confirmed.
    assert apex.state["confirmed"] == [], (
        "evidence-less forced-consult rc must not be confirmed (evidence gate bypass)")
    # It must be demoted to hypothesis instead.
    hyps = sd.state.get("hypotheses", [])
    assert any(h.get("vuln_class") == "rce" for h in hyps), (
        "evidence-less forced-consult rc must land in hypotheses")
