import json

from amaterasu.agent.orchestrator import run
from amaterasu.agent.provider import FakeProvider


class _Res:
    def __init__(self, out): self.stdout = out


class _Hit:
    def __init__(self, ref, source, tier, vc):
        self.ref, self.source, self.impact_tier, self.vuln_class = ref, source, tier, vc
        self.snippet, self.title = "note", ref


def test_run_mock_end_to_end(tmp_path):
    # recon finds one in-scope subdomain with one surface item; hunt returns a
    # candidate; validate confirms it; report runs. All offline via fakes.
    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\nevil.com\n")          # evil.com filtered by scope
        return _Res("")

    def query_fn(text):
        return [_Hit("CVE-1", "watchstack", 0, ["lfi"])]

    provider = FakeProvider([
        # triage -> suspected classes (consumed once per host before hunt)
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.5,"evidence":""}]\n```',
        # hunt -> one candidate
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl https://api.t.com/x"}]\n```',
        # validate -> confirm
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        # report
        '```json\n{"summary":"1 confirmed"}\n```',
    ])

    # one surface item is seeded so hunt has something to chew on
    seed_surface = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[],
               base=tmp_path, provider=provider, runner_fn=runner_fn,
               query_fn=query_fn, seed_surface=seed_surface, max_hunts=4)

    # blackboard evolved through to report
    assert apex.state["phase"] == "report"
    # evil.com was scope-filtered; api.t.com is a subdomain
    hosts = [s["host"] for s in apex.state["subdomains"]]
    assert "api.t.com" in hosts and "evil.com" not in hosts
    # intel was written by the deterministic analyst
    assert any(i["ref"] == "CVE-1" for i in apex.state["intel"])
    # the confirmed finding rolled up to the apex
    assert len(apex.state["confirmed"]) == 1
    assert apex.state["confirmed"][0]["host"] == "api.t.com"
    # report.md exists
    assert (tmp_path / "t.com" / "report.md").exists()


def test_run_mock_blocks_out_of_scope_poc(tmp_path):
    # hunt returns a candidate whose PoC touches an out-of-scope host -> NOT confirmed
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([
        '```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/x","poc":"curl https://evil.com/x"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://evil.com/x"}\n```',
        '```json\n{"summary":"x"}\n```',
    ])
    seed = [{"url": "https://api.t.com/x", "param": "u", "vuln_class": "ssrf", "impact_tier": 1}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=4)
    # PoC touched evil.com -> scope audit blocks promotion to confirmed
    assert len(apex.state["confirmed"]) == 0


def test_pending_internal_notice_reports_unmapped_hosts(tmp_path):
    from amaterasu.agent.orchestrator import _pending_internal_notice
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    apex.add_subdomain("box.zone.net", live=True, tech=[], tier="internal")
    # box.zone.net has no fingerprint set -> still pending
    msg = _pending_internal_notice(apex)
    assert "1 internal-tier host" in msg
    assert "--tier internal" in msg


def test_pending_internal_notice_empty_when_none_pending(tmp_path):
    from amaterasu.agent.orchestrator import _pending_internal_notice
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    assert _pending_internal_notice(apex) == ""


def test_pending_internal_notice_pluralizes_correctly(tmp_path):
    from amaterasu.agent.orchestrator import _pending_internal_notice
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("a.zone.net", live=True, tech=[], tier="internal")
    apex.add_subdomain("b.zone.net", live=True, tech=[], tier="internal")
    assert "2 internal-tier hosts" in _pending_internal_notice(apex)
