"""Group A (recon data quality) ORCHESTRATOR-level wiring tests.

The per-module unit tests all pass against fakes, which is exactly how the
production path managed to silently no-op: each dispatcher worked, but nothing
proved the orchestrator called it at a point where its output could still be
consumed in the SAME run. These tests drive orchestrator.run()'s triage phase
end-to-end with a canned runner_fn (nmap XML / gowitness JSONL) and a
policy-denying fake ROE, and assert the three data flows the review found
broken:

  (a) a host's visual_signal reaches the triage prompt on the FIRST run,
  (b) an nmap-derived product lands in context_cves in the SAME run,
      including for ports that were already in state from a prior run,
  (c) a ROE-denied tool is not dispatched and emits policy_deny.

A non-FakeProvider stub is used on purpose: FakeProvider puts run() in `mock`
mode, which disables the policy gate and the dork dispatch entirely.
"""
from __future__ import annotations

import json
import sys
import types

from amaterasu.agent import orchestrator
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.telemetry import parse_events

NMAP_XML = (
    '<?xml version="1.0"?><nmaprun><host><address addr="1.2.3.4"/><ports>'
    '<port portid="8080"><state state="open"/>'
    '<service name="http" product="Jetty" version="9.4.31"/></port>'
    '</ports></host></nmaprun>')

GOWITNESS_REC = {"url": "https://h0.t.com", "response_code": 200,
                 "title": "Jetty Admin", "screenshot": "h0.t.com.png",
                 "technologies": [{"value": "jetty"}]}

ROE_TEXT = "Rules of engagement: no automated Google dorking of any kind."


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout
        self.stderr = ""


class _StubProvider:
    """Keyword-routed canned replies. NOT FakeProvider -> run() is non-mock, so
    the policy gate is actually built and consulted."""

    def __init__(self):
        self.prompts: list[str] = []

    def complete(self, prompt, **kw):
        self.prompts.append(prompt)
        if "deny_tools" in prompt:
            # the ROE forbids dorking; nmap/gowitness stay allowed
            return '```json\n{"deny_tools": ["google-dork"], "deny_categories": []}\n```'
        if '"suspected"' in prompt or "suspected" in prompt:
            return '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
        return "```json\n[]\n```"


def _stub_rag(monkeypatch):
    """Keep the non-mock triage path from constructing a real embedder/vector
    store (model load) — this is a wiring test, not a RAG test."""
    q = types.ModuleType("amaterasu.rag.query")
    q.query = lambda text, k=6, embedder=None, store=None: []
    emb = types.ModuleType("amaterasu.rag.embed")
    emb.Embedder = lambda *a, **kw: object()
    st = types.ModuleType("amaterasu.rag.store")
    st.Store = lambda *a, **kw: object()
    monkeypatch.setitem(sys.modules, "amaterasu.rag.query", q)
    monkeypatch.setitem(sys.modules, "amaterasu.rag.embed", emb)
    monkeypatch.setitem(sys.modules, "amaterasu.rag.store", st)


def _fake_match_cves(monkeypatch):
    """The real B2 CVE index is a generated, gitignored corpus — assert on the
    WIRING (was match_cves re-run against the nmap-enriched fingerprint?) not on
    the corpus contents."""
    monkeypatch.setattr(
        orchestrator.cve_match_mod, "match_cves",
        lambda fp, **kw: [{"cve_id": "CVE-FAKE", "product": p, "severity": "high",
                           "tier": "possible", "cvss": 9.0, "impact_vector": "rce",
                           "exploit_links": [], "fp_version": "", "version_range": "",
                           "confidence": 0.5}
                          for p in (fp or {}).get("server", {}).get("tech", [])])


def _setup_apex(tmp_path, *, open_ports):
    apex = Apex(tmp_path / "t.com")
    apex.state["roe_text"] = ROE_TEXT
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    sd = apex.subdomain("h0.t.com")
    sd.set_fingerprint({"server": {"tech": [], "versions": {}, "cve": []},
                        "client": {}, "js": {}})
    # ports left behind by an EARLIER run: un-enriched (no "service" key)
    sd.state["open_ports"] = list(open_ports)
    sd.save()
    apex.save()
    return apex


def _runner_fn(evidence_dir):
    def runner_fn(tool, target, extra_args=()):
        args = list(extra_args)
        if tool == "nmap":
            return _Res(stdout=NMAP_XML)
        if tool == "gowitness":
            # write the jsonl exactly where the dispatcher told us to
            path = args[args.index("--write-jsonl-file") + 1]
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(GOWITNESS_REC) + "\n")
            return _Res(stdout="")
        if tool == "google-dork":
            raise AssertionError("google-dork is ROE-denied and must not run")
        return _Res(stdout="")
    return runner_fn


def _run(tmp_path, monkeypatch, provider):
    _stub_rag(monkeypatch)
    _fake_match_cves(monkeypatch)
    apex = _setup_apex(tmp_path, open_ports=[{"host": "h0.t.com", "port": 8080}])
    return orchestrator.run(
        "t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=_runner_fn(apex.dir / "evidence"),
        query_fn=lambda t: [], phases=["triage"], max_hunts=0)


def test_visual_signal_reaches_triage_on_the_first_run(tmp_path, monkeypatch):
    provider = _StubProvider()
    apex = _run(tmp_path, monkeypatch, provider)

    # (a) the gowitness capture is in state AND made it into the triage prompt
    shots = apex.subdomain("h0.t.com").state.get("screenshots", [])
    assert [s["title"] for s in shots] == ["Jetty Admin"]
    triage_prompts = [p for p in provider.prompts if "h0.t.com" in p
                      and "deny_tools" not in p]
    assert triage_prompts, "triage was never prompted"
    assert any("Jetty Admin" in p for p in triage_prompts), \
        "visual_signal was empty at triage time (screenshots ran too late)"


def test_nmap_product_reaches_context_cves_in_the_same_run(tmp_path, monkeypatch):
    apex = _run(tmp_path, monkeypatch, _StubProvider())
    sd = apex.subdomain("h0.t.com")

    # (b) a port carried over from a PRIOR run (no "service" key) still gets
    # enriched this run, and the CVE matcher is re-run on the enriched fp.
    ports = sd.state["open_ports"]
    assert ports[0]["service"] == "http" and ports[0]["product"] == "jetty"
    assert "jetty" in sd.state["fingerprint"]["server"]["tech"]
    assert "jetty" in {c["product"] for c in sd.state.get("context_cves", [])}


def test_context_cves_carry_msf_note_after_triage_batch(tmp_path, monkeypatch):
    """match_cves() output must be annotate()-d with msf_note before it's
    stored on sd.state['context_cves'] -- i.e. Task 3's orchestrator wiring
    of the service-scan re-enrichment call site actually ran, not just
    Task 2's standalone msf_match.annotate()."""
    calls = []

    def fake_annotate(cves, runner_fn):
        calls.append(len(cves))
        return [{**c, "msf_note": "TEST-SENTINEL"} for c in cves]

    monkeypatch.setattr(orchestrator.msf_match_mod, "annotate", fake_annotate)
    apex = _run(tmp_path, monkeypatch, _StubProvider())
    sd = apex.subdomain("h0.t.com")

    assert calls, "msf_match.annotate() was never called from the orchestrator wiring"
    cves = sd.state.get("context_cves", [])
    assert cves, "context_cves is empty -- nothing to annotate (fixture regression)"
    assert all(c.get("msf_note") == "TEST-SENTINEL" for c in cves)


def test_roe_denied_tool_is_not_dispatched_and_emits_policy_deny(tmp_path, monkeypatch):
    apex = _run(tmp_path, monkeypatch, _StubProvider())
    # (c) the fake ROE forbids dorking -> no dispatch (runner asserts) + an event
    denies = [r for r in parse_events(apex.dir / "events.jsonl")
              if r.get("type") == "policy_deny"]
    assert any(r.get("detail", {}).get("tool") == "google-dork" for r in denies)


def test_screenshots_are_not_duplicated_on_a_resumed_run(tmp_path, monkeypatch):
    """The state list is host-keyed and appended to; without dedup a resumed run
    grows it (and the triage visual_signal) without bound."""
    provider = _StubProvider()
    apex = _run(tmp_path, monkeypatch, provider)
    assert len(apex.subdomain("h0.t.com").state["screenshots"]) == 1

    apex2 = orchestrator.run(
        "t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=_StubProvider(), runner_fn=_runner_fn(apex.dir / "evidence"),
        query_fn=lambda t: [], phases=["triage"], max_hunts=0)
    assert len(apex2.subdomain("h0.t.com").state["screenshots"]) == 1
