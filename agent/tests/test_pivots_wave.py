"""Spec 4 Task 2 — pop_wave: distinct-class leads per wave, diversity preserved."""
from amaterasu.agent import pivots as pv
from amaterasu.agent.pivots import Worklist, Lead


def _wl_push():
    return Worklist([], is_tested=lambda k: False, in_scope=lambda h: True)


def test_push_rejects_garbage_recon_leads():
    wl = _wl_push()
    # tool help-text parsed as an "endpoint": has spaces / a flag / no scheme
    assert wl.push(Lead(url="ffuf -u URL -w list", host="h", param="",
                        vuln_class="xss", priority=1.0, depth=0, case="seed")) is False
    assert wl.push(Lead(url="-oJ output.json", host="h", param="",
                        vuln_class="xss", priority=1.0, depth=0, case="seed")) is False
    assert wl.push(Lead(url="Usage: sqlmap [options]", host="h", param="",
                        vuln_class="sqli", priority=1.0, depth=0, case="seed")) is False
    # a real URL still enqueues
    assert wl.push(Lead(url="http://h/a?q=1", host="h", param="q",
                        vuln_class="xss", priority=1.0, depth=0, case="seed")) is True


def _wl(classes):
    # Non-numeric path segments (u0, u1, ...) so distinct same-class leads stay
    # distinct under lead clustering (#4 collapses pure-numeric/UUID/hex segments);
    # these fixtures test wave class-diversity mechanics, not endpoint templates.
    seeds = [pv.make_lead(url=f"http://h/u{i}", host="h", vuln_class=c, case="suspected")
             for i, c in enumerate(classes)]
    return pv.Worklist(seeds, is_tested=lambda k: False, in_scope=lambda h: True)


def test_pop_wave_returns_distinct_classes():
    wl = _wl(["sqli", "xss", "sqli", "idor"])
    wave = wl.pop_wave(3)
    assert len(wave) == 3
    assert len({l.vuln_class for l in wave}) == 3      # all distinct
    assert {l.vuln_class for l in wave} == {"sqli", "xss", "idor"}


def test_deferred_same_class_lead_still_servable_next_pop():
    wl = _wl(["sqli", "sqli"])
    wave = wl.pop_wave(3)
    assert [l.vuln_class for l in wave] == ["sqli"]     # only one sqli in a wave
    assert len(wl) == 1                                  # the second sqli remains
    nxt = wl.pop()
    assert nxt is not None and nxt.vuln_class == "sqli"  # not lost


def test_pop_wave_width1_matches_single_pop():
    wl = _wl(["sqli", "xss"])
    wave = wl.pop_wave(1)
    assert len(wave) == 1


def test_pop_wave_empty_worklist():
    wl = _wl([])
    assert wl.pop_wave(4) == []
