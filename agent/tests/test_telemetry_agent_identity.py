"""Per-agent telemetry identity: lifetime + thread isolation.

Two defects this file pins (both regressions of the I1 "stamp an agent_id on
llm_call* events" change, which put the identity on ONE shared, never-cleared
EventLog attribute):

1. The identity outlived its lead: `auth_hunt`/`validate`/`report` (and the
   next host's `cve_analyst`) kept emitting `llm_call*` stamped with a hunt
   agent that had finished, which `tui/aggregate._touch` then re-dated and
   re-marked as thinking -- i.e. the cockpit rendered a dead agent as live.
2. At the default `HUNT_WAVE_WIDTH` (4), every concurrent wave worker wrote
   the SAME attribute, so the last writer won and the whole wave's llm_call*
   events collapsed onto one lead's agent_id.

Both are "render a state that is a lie" bugs (`tui/liveness.py`'s binding
anti-goal), so they are tested through the real `run()` path, not against the
EventLog in isolation.
"""
import json
import re
import threading

import pytest

from amaterasu.agent.orchestrator import run
from amaterasu.agent.provider import FakeProvider


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch):
    """Same hermetic posture as test_orchestrator_phases.py: no real CVE index,
    and the pre-lead reachability GET never touches the network."""
    monkeypatch.setattr("amaterasu.agent.cve_match.match_cves", lambda *a, **k: [])
    monkeypatch.setattr("amaterasu.agent.cve_match.fp_products", lambda *a, **k: [])
    from amaterasu.agent import replay as replay_mod
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))


def _runner_fn(tool, target):
    class _R:
        stdout = "api.t.com\n" if tool == "subfinder" else ""
    return _R()


def _events(apex):
    return [json.loads(l) for l in
            (apex.dir / "events.jsonl").read_text().splitlines() if l.strip()]


def _llm_events(apex):
    return [e for e in _events(apex)
            if e.get("type") in ("llm_call", "llm_call_start", "llm_call_aborted")]


class _RoleProvider(FakeProvider):
    """Answers by ROLE instead of by a fixed queue position, so the run really
    reaches `validate` + `report` (the hunt reply carries the request/response
    pair the evidence floor requires to promote a candidate at all) regardless
    of how many strategist/forge calls the pipeline interleaves."""

    _HUNT = ('```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x",'
             '"poc":"GET /x?f=/etc/passwd",'
             '"request":"GET /x?f=/etc/passwd HTTP/1.1\\nHost: api.t.com\\n\\n",'
             '"response":"HTTP/1.1 200 OK\\n\\nroot:x:0:0"}]\n```')
    _VALIDATE = '```json\n{"confirmed": false, "severity": "low", "poc": "GET /x"}\n```'

    def complete(self, prompt, **kw):
        m = re.search(r"# ROLE: (\S+)", prompt)
        role = m.group(1) if m else "?"
        self._responses = [{"hunt": self._HUNT,
                            "validate": self._VALIDATE}.get(role, '```json\n{}\n```')]
        return super().complete(prompt, **kw)


def test_post_hunt_phases_never_inherit_a_hunt_agent_id(tmp_path, monkeypatch):
    """A `validate`/`report` llm_call must not carry a `hunt:` agent_id: those
    phases are not that agent, and attributing their calls to it resurrects a
    finished entity in the roster."""
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)

    provider = _RoleProvider([])
    seed = [{"url": "https://api.t.com/x", "param": "f",
             "vuln_class": "lfi", "impact_tier": 0}]

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=_runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=4,
               phases=["recon", "hunt", "validate", "report"])

    llm = _llm_events(apex)
    # Guard the guard: the identity really does reach the hunt's own calls, so a
    # green assertion below can't be green merely because nothing was stamped.
    assert any(str(e.get("agent_id") or "").startswith("hunt:")
               for e in llm if e.get("phase") == "hunt"), \
        "no hunt llm_call carried an agent_id -- the test lost its subject"

    post = [e for e in llm if e.get("phase") in ("validate", "report")]
    assert post, "no validate/report llm_call was emitted -- nothing to check"

    leaked = [(e.get("phase"), e.get("agent_id")) for e in post
              if str(e.get("agent_id") or "").startswith("hunt:")]
    assert leaked == [], f"post-hunt phases inherited a finished hunt agent: {leaked}"


def test_concurrent_leads_do_not_collapse_onto_one_agent_id(tmp_path, monkeypatch):
    """At width>1 each lead's llm_call* events must carry that lead's OWN
    agent_id. The provider below blocks every hunt call until both concurrent
    leads have stamped their identity, which is precisely the interleaving a
    single shared attribute loses."""
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 4)

    gate = threading.Barrier(2)

    class _OverlappingProvider(FakeProvider):
        def complete(self, prompt, **kw):
            # Only hunt-dispatched calls carry a `hunt:` identity; let every
            # other phase's call (triage/report/...) straight through.
            aid = getattr(self.event_log, "_current_agent_id", None) or ""
            if aid.startswith("hunt:"):
                try:
                    gate.wait(timeout=10)   # both leads have now stamped theirs
                except threading.BrokenBarrierError:
                    pass                    # only one lead ran -> asserts below fail
            return super().complete(prompt, **kw)

    provider = _OverlappingProvider(['```json\n[]\n```'] * 20)
    seed = [
        {"url": "https://api.t.com/a", "param": "p", "vuln_class": "ssrf",
         "impact_tier": 0},
        {"url": "https://api.t.com/b", "param": "q", "vuln_class": "lfi",
         "impact_tier": 0},
    ]

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=_runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=6,
               phases=["recon", "fingerprint", "triage", "hunt"])

    dispatched = {e["detail"]["agent_id"] for e in _events(apex)
                  if e.get("type") == "agent_dispatch" and e["detail"].get("agent_id")}
    assert len(dispatched) >= 2, f"expected a multi-lead wave, dispatched={dispatched}"

    stamped = {str(e.get("agent_id")) for e in _llm_events(apex)
               if str(e.get("agent_id") or "").startswith("hunt:")}
    assert stamped == dispatched, (
        "concurrent leads' llm_call* events collapsed onto a subset of the "
        f"dispatched agents: stamped={stamped} dispatched={dispatched}")
