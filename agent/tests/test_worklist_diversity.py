"""Spec 3 Task 1 — breadth-quota (diversity-pop) on the hunt Worklist."""
from amaterasu.agent import config
from amaterasu.agent.pivots import Worklist, Lead


def _wl(leads, diversity=True):
    return Worklist(leads, is_tested=lambda k: False,
                    in_scope=lambda h: True, diversity=diversity)


def test_diversity_pop_covers_each_class_once_before_any_class_deepens(monkeypatch):
    # PB2a note: sqli/xss/idor are HIGH_VALUE_CLASSES by default (K coverage
    # slots), which would change this test's single-slot-per-class assertions
    # for reasons orthogonal to what this test is checking (the Spec 3 breadth
    # quota itself). Disable the high-value reserve here so this test still
    # exercises plain single-slot-per-class coverage.
    monkeypatch.setattr(config, "HIGH_VALUE_CLASSES", frozenset())
    # Cold seed leads; priorities kept ABOVE the impact-heavy range so nothing is
    # confused with a boost. Best-class order: sqli(-0.9) < xss(-0.5) < idor(-0.2).
    leads = [
        Lead(priority=-0.9, url="http://h/u1", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.4, url="http://h/u2", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.5, url="http://h/u3", host="h", vuln_class="xss", case="seed"),
        Lead(priority=-0.2, url="http://h/u4", host="h", vuln_class="idor", case="seed"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(4)]
    assert got[:3] == ["sqli", "xss", "idor"]   # one per class, best-class-first
    assert got[3] == "sqli"                       # THEN the 2nd sqli (depth)
    assert wl.pop() is None


def test_diversity_false_is_pure_best_first():
    leads = [
        Lead(priority=-0.9, url="http://h/u1", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.4, url="http://h/u2", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.5, url="http://h/u3", host="h", vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads, diversity=False)
    got = [wl.pop().priority for _ in range(3)]
    assert got == [-0.9, -0.5, -0.4]              # exact min-heap order


def test_cve_and_pivot_cases_preempt_cold_coverage():
    # A cve lead and a pivot lead each pop before a cold unserved-class seed, even
    # though the seed's class is unserved and the seed's priority is more negative.
    leads = [
        Lead(priority=-5.0, url="http://h/u1", host="h", vuln_class="rce", case="seed"),
        Lead(priority=-0.1, url="http://h/u2", host="h", vuln_class="known-cve", case="cve"),
        Lead(priority=-0.1, url="http://h/u3", host="h", vuln_class="xss", case="pivot"),
    ]
    wl = _wl(leads)
    first_two = {wl.pop().case, wl.pop().case}
    assert first_two == {"cve", "pivot"}          # both preempt the high-impact seed
    assert wl.pop().case == "seed"                # cold seed only after exempt leads


def test_high_impact_seed_does_not_preempt_breadth(monkeypatch):
    # PB2a note: rce is a HIGH_VALUE_CLASS by default (K coverage slots), which
    # would keep it "uncovered" past the first pop for reasons orthogonal to what
    # this test is checking (that a high-impact priority alone can't preempt
    # breadth). Disable the high-value reserve here to isolate that behavior.
    monkeypatch.setattr(config, "HIGH_VALUE_CLASSES", frozenset())
    # Two classes, one with a very negative (high-impact) priority. Coverage still
    # gives the other class its slot before the high-impact class deepens.
    leads = [
        Lead(priority=-9.0, url="http://h/u1", host="h", vuln_class="rce", case="seed"),
        Lead(priority=-8.0, url="http://h/u2", host="h", vuln_class="rce", case="seed"),
        Lead(priority=-0.1, url="http://h/u3", host="h", vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(3)]
    assert got == ["rce", "xss", "rce"]           # xss covered before 2nd rce


def test_always_on_is_lowest_coverage_tier():
    # A real seed class with priority WORSE (less negative) than a baseline class
    # must still be covered before the baseline class (real-before-speculative).
    leads = [
        Lead(priority=-0.1, url="http://h/u1", host="h", vuln_class="xss", case="seed"),
        Lead(priority=-0.3, url="http://h/u2", host="h", vuln_class="cors", case="always_on"),
        Lead(priority=-0.3, url="http://h/u3", host="h", vuln_class="host-header", case="always_on"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(3)]
    assert got[0] == "xss"                    # real class first despite worse priority
    assert set(got[1:]) == {"cors", "host-header"}


def test_empty_class_is_one_bucket():
    leads = [
        Lead(priority=-0.3, url="http://h/u1", host="h", vuln_class="", case="root"),
        Lead(priority=-0.2, url="http://h/u2", host="h", vuln_class="", case="root"),
        Lead(priority=-0.1, url="http://h/u3", host="h", vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(3)]
    assert got == ["", "xss", ""]                 # "" served once, then xss, then "" depth


# --- PB2a: high-value class quota reserve (the XSS 0/5 starvation fix) ---

def test_high_value_class_gets_multiple_coverage_slots(monkeypatch):
    monkeypatch.setattr(config, "HIGH_VALUE_CLASSES", frozenset({"xss"}))
    monkeypatch.setattr(config, "COVERAGE_SLOTS_HIGH_VALUE", 3)
    leads = [
        Lead(priority=-5.0, url="http://h/a?q=1", host="h", param="q",
             vuln_class="xss", case="seed"),
        Lead(priority=-2.0, url="http://h/b?q=2", host="h", param="q",
             vuln_class="xss", case="seed"),
        Lead(priority=-1.0, url="http://h/", host="h", vuln_class="xss", case="seed"),
        Lead(priority=-1.5, url="http://h/login", host="h", param="email",
             vuln_class="sqli", case="seed"),
    ]
    wl = _wl(leads)
    popped = []
    while (lead := wl.pop()) is not None:
        popped.append((lead.vuln_class, lead.url))
    xss_served = [p for p in popped if p[0] == "xss"]
    # all 3 xss leads served (strong ?q= first), not just one
    assert len(xss_served) == 3
    assert xss_served[0][1] == "http://h/a?q=1"   # best priority first


def test_non_high_value_class_served_once_in_coverage(monkeypatch):
    monkeypatch.setattr(config, "HIGH_VALUE_CLASSES", frozenset({"xss"}))
    monkeypatch.setattr(config, "COVERAGE_SLOTS_HIGH_VALUE", 3)
    leads = [
        Lead(priority=-1.0, url="http://h/1", host="h", vuln_class="csrf", case="seed"),
        Lead(priority=-2.0, url="http://h/2", host="h", vuln_class="csrf", case="seed"),
        Lead(priority=-3.0, url="http://h/x?q=1", host="h", param="q",
             vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads)
    order = [wl.pop().vuln_class for _ in range(3)]
    # csrf (non-high-value) served once in coverage before its 2nd lead;
    # xss served in coverage too; then csrf's 2nd falls to depth LAST.
    assert order[:2].count("csrf") == 1 or order[0] != order[1]  # diversity preserved
