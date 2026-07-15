"""Spec 4 Task 2 — pop_wave: distinct-class leads per wave, diversity preserved."""
from amaterasu.agent import pivots as pv


def _wl(classes):
    seeds = [pv.make_lead(url=f"http://h/{i}", host="h", vuln_class=c, case="suspected")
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
