"""Task 3 — orchestrator wiring: source seed helper, --sandbox gate, provenance,
and the SOURCE EVIDENCE hunt-body injection."""
from __future__ import annotations

from amaterasu.agent import orchestrator as orch


class _FakeElog:
    def __init__(self):
        self.events = []

    def subsystem(self, name, **kw):
        self.events.append((name, kw))


def test_source_seed_folds_into_worklist():
    item = {"url": "https://x.com/proxy", "host": "x.com", "param": "url",
            "vuln_class": "ssrf", "source_grounded": True, "sub_type": "reachable",
            "evidence": {"file": "a.js", "line": 4, "snippet": "axios.get(..)"},
            "gated_by": None}

    def fake_mine(_dir, **_):
        return {"routes": [], "sinks": [], "authz_gaps": []}

    def fake_convert(_cat, _host, **_):
        return [item], []

    elog = _FakeElog()
    seed = orch._source_seed_surface("/some/src", "x.com", base_url="https://x.com",
                                     sandbox=False, mine_fn=fake_mine,
                                     convert_fn=fake_convert, elog=elog)
    assert seed == [item]
    assert ("source_provenance", {"source_read": True}) in elog.events


def test_sandbox_skips_resolution():
    called = {"n": 0}

    def fake_mine(_dir, **_):
        called["n"] += 1
        return {"routes": [], "sinks": [], "authz_gaps": []}

    elog = _FakeElog()
    seed = orch._source_seed_surface("/some/src", "x.com", base_url="https://x.com",
                                     sandbox=True, mine_fn=fake_mine,
                                     convert_fn=lambda *a, **k: ([], []), elog=elog)
    assert seed is None
    assert called["n"] == 0
    assert ("source_provenance", {"source_read": False}) in elog.events


def test_missing_source_dir_fail_open():
    seed = orch._source_seed_surface(None, "x.com", base_url="https://x.com",
                                     sandbox=False, elog=_FakeElog())
    assert seed is None


def test_hunt_body_injects_source_evidence_gated_off():
    item = {"url": "https://x.com/exp", "host": "x.com", "param": "",
            "vuln_class": "ssrf", "sub_type": "gated_off", "gated_by": "config.experimental",
            "evidence": {"file": "routes.js", "line": 2, "snippet": "axios.get(url)"}}
    body = orch._hunt_body(item)
    assert "SOURCE EVIDENCE" in body
    assert "routes.js:2" in body
    assert "config.experimental" in body
    # gated-off guidance: record a hypothesis, don't treat the 404 as dead
    assert "hypothes" in body.lower()


def test_hunt_body_injects_source_evidence_reachable():
    item = {"url": "https://x.com/u", "host": "x.com", "param": "id",
            "vuln_class": "idor", "sub_type": "reachable", "gated_by": None,
            "evidence": {"file": "u.js", "line": 7, "snippet": "db.get(id)"}}
    body = orch._hunt_body(item)
    assert "SOURCE EVIDENCE" in body
    assert "u.js:7" in body


def test_argparse_source_flags():
    p = orch._build_parser()
    a = p.parse_args(["apex.com", "--scope", "s", "--source-dir", "/src", "--sandbox"])
    assert a.source_dir == "/src"
    assert a.sandbox is True
    b = p.parse_args(["apex.com", "--scope", "s"])
    assert b.source_dir is None
    assert b.sandbox is False


# ── Task 3 fix: source metadata must survive Lead -> item rebuild (threading bug) ──
from amaterasu.agent import pivots as _pivots


def _source_surface_item():
    return {"url": "https://x.com/exp", "host": "x.com", "param": "",
            "vuln_class": "ssrf", "impact_tier": 1, "rank_boost": 3,
            "method": "POST", "resource": "/exp", "case": "source",
            "source": "source_miner", "source_grounded": True, "sub_type": "gated_off",
            "gated_by": "config.experimental",
            "evidence": {"file": "r.js", "line": 2, "snippet": "axios.get(url)"}}


def test_lead_to_item_carries_source_metadata():
    s = _source_surface_item()
    lead = _pivots.make_lead(url=s["url"], host=s["host"], param=s["param"],
                             vuln_class=s["vuln_class"], seed=s, case="seed")
    item = orch._lead_to_item(lead)
    assert item["source_grounded"] is True
    assert item["evidence"]["file"] == "r.js"
    assert item["gated_by"] == "config.experimental"
    assert item["sub_type"] == "gated_off"
    # and _hunt_body built from THIS item injects the evidence line
    assert "SOURCE EVIDENCE" in orch._hunt_body(item)


def test_lead_to_item_plain_lead_has_no_source_keys():
    lead = _pivots.make_lead(url="https://x.com/u", host="x.com", param="id",
                             vuln_class="idor", seed=None, case="seed")
    item = orch._lead_to_item(lead)
    assert "source_grounded" not in item
    assert "evidence" not in item
