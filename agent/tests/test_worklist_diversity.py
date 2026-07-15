"""Spec 3 Task 1 — breadth-quota (diversity-pop) on the hunt Worklist."""
from amaterasu.agent.pivots import Worklist, Lead


def _wl(leads, diversity=True):
    return Worklist(leads, is_tested=lambda k: False,
                    in_scope=lambda h: True, diversity=diversity)


def test_diversity_pop_covers_each_class_once_before_any_class_deepens():
    # Cold seed leads; priorities kept ABOVE the impact-heavy range so nothing is
    # confused with a boost. Best-class order: sqli(-0.9) < xss(-0.5) < idor(-0.2).
    leads = [
        Lead(priority=-0.9, url="u1", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.4, url="u2", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.5, url="u3", host="h", vuln_class="xss", case="seed"),
        Lead(priority=-0.2, url="u4", host="h", vuln_class="idor", case="seed"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(4)]
    assert got[:3] == ["sqli", "xss", "idor"]   # one per class, best-class-first
    assert got[3] == "sqli"                       # THEN the 2nd sqli (depth)
    assert wl.pop() is None


def test_diversity_false_is_pure_best_first():
    leads = [
        Lead(priority=-0.9, url="u1", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.4, url="u2", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.5, url="u3", host="h", vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads, diversity=False)
    got = [wl.pop().priority for _ in range(3)]
    assert got == [-0.9, -0.5, -0.4]              # exact min-heap order


def test_cve_and_pivot_cases_preempt_cold_coverage():
    # A cve lead and a pivot lead each pop before a cold unserved-class seed, even
    # though the seed's class is unserved and the seed's priority is more negative.
    leads = [
        Lead(priority=-5.0, url="u1", host="h", vuln_class="rce", case="seed"),
        Lead(priority=-0.1, url="u2", host="h", vuln_class="known-cve", case="cve"),
        Lead(priority=-0.1, url="u3", host="h", vuln_class="xss", case="pivot"),
    ]
    wl = _wl(leads)
    first_two = {wl.pop().case, wl.pop().case}
    assert first_two == {"cve", "pivot"}          # both preempt the high-impact seed
    assert wl.pop().case == "seed"                # cold seed only after exempt leads


def test_high_impact_seed_does_not_preempt_breadth():
    # Two classes, one with a very negative (high-impact) priority. Coverage still
    # gives the other class its slot before the high-impact class deepens.
    leads = [
        Lead(priority=-9.0, url="u1", host="h", vuln_class="rce", case="seed"),
        Lead(priority=-8.0, url="u2", host="h", vuln_class="rce", case="seed"),
        Lead(priority=-0.1, url="u3", host="h", vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(3)]
    assert got == ["rce", "xss", "rce"]           # xss covered before 2nd rce


def test_always_on_is_lowest_coverage_tier():
    # A real seed class with priority WORSE (less negative) than a baseline class
    # must still be covered before the baseline class (real-before-speculative).
    leads = [
        Lead(priority=-0.1, url="u1", host="h", vuln_class="xss", case="seed"),
        Lead(priority=-0.3, url="u2", host="h", vuln_class="cors", case="always_on"),
        Lead(priority=-0.3, url="u3", host="h", vuln_class="host-header", case="always_on"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(3)]
    assert got[0] == "xss"                    # real class first despite worse priority
    assert set(got[1:]) == {"cors", "host-header"}


def test_empty_class_is_one_bucket():
    leads = [
        Lead(priority=-0.3, url="u1", host="h", vuln_class="", case="root"),
        Lead(priority=-0.2, url="u2", host="h", vuln_class="", case="root"),
        Lead(priority=-0.1, url="u3", host="h", vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(3)]
    assert got == ["", "xss", ""]                 # "" served once, then xss, then "" depth
