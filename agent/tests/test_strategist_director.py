"""Spec 4 Task 8 — bounded LLM director: WavePlan -> scope-gated worklist effects."""
from amaterasu.agent import pivots as pv
from amaterasu.agent import strategist_effects as eff
from amaterasu.agent import config


def _wl(classes):
    seeds = [pv.make_lead(url=f"http://h/{i}", host="h", vuln_class=c, case="suspected")
             for i, c in enumerate(classes)]
    return pv.Worklist(seeds, is_tested=lambda k: False, in_scope=lambda h: h == "h")


class _Pending:
    def __init__(self): self.added = []
    def add(self, host, leads): self.added.append((host, leads))


def test_director_budget_formula():
    assert config.director_budget(1) == 1
    assert config.director_budget(3) == 1
    assert config.director_budget(10) == 4


def test_apply_wave_plan_reprioritizes_and_spawns_in_scope():
    wl = _wl(["sqli", "xss"])
    pend = _Pending()
    plan = {"reprioritize": ["xss"], "drop": ["sqli"],
            "spawn": [{"url": "http://h/new", "host": "h", "param": "q", "vuln_class": "ssti"}],
            "direct_lead": None, "deepen": []}
    out = eff.apply_wave_plan(plan, worklist=wl, pending=pend, current_host="h")
    assert out["spawned_here"] == 1
    assert out["dropped"] >= 1


def test_apply_wave_plan_refuses_out_of_scope_spawn():
    wl = _wl(["sqli"])
    pend = _Pending()
    plan = {"reprioritize": [], "drop": [], "direct_lead": None, "deepen": [],
            "spawn": [{"url": "http://evil/x", "host": "evil", "param": "", "vuln_class": "xss"}]}
    out = eff.apply_wave_plan(plan, worklist=wl, pending=pend, current_host="h")
    assert out["spawned_here"] == 0
    assert pend.added == []                       # out-of-scope host never enqueued


def test_apply_wave_plan_refuses_spoofed_host_claim():
    # Regression: a director/LLM-claimed "host" field that lies about the URL's
    # real destination must not bypass the scope gate. Worklist.push (and the
    # in-scope check here) key on lead.host, so if the claimed "host" were trusted
    # over the URL's true host, this spawn would slip through as in-scope "h" while
    # actually hunting the out-of-scope url.
    wl = _wl(["sqli"])
    pend = _Pending()
    plan = {"reprioritize": [], "drop": [], "direct_lead": None, "deepen": [],
            "spawn": [{"url": "http://evil/x", "host": "h", "param": "", "vuln_class": "xss"}]}
    out = eff.apply_wave_plan(plan, worklist=wl, pending=pend, current_host="h")
    assert out["spawned_here"] == 0
    assert pend.added == []                        # spoofed host never enqueued anywhere


def test_apply_wave_plan_none_is_noop():
    wl = _wl(["sqli"])
    out = eff.apply_wave_plan(None, worklist=wl, pending=_Pending(), current_host="h")
    assert out == {"reprioritized": 0, "dropped": 0, "spawned_here": 0, "spawned_pending": 0}
