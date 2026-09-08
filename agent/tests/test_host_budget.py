from amaterasu.agent import host_budget as hb
from amaterasu.agent.config import HOST_BUDGET_MAX_SHARE, HOST_BUDGET_MIN_PER_HOST


def _state(n_items, *, sensitive=0, product=False):
    """A subdomain state carrying n_items surface entries, `sensitive` of which sit
    on a money/PII path, optionally with one product marker (an authed route)."""
    surface = []
    for i in range(n_items):
        path = f"/payment/{i}" if i < sensitive else f"/page/{i}"
        item = {"url": f"https://h.test{path}", "resource": path,
                "param": "", "vuln_class": "generic"}
        if product and i == 0:
            item["auth_level"] = "authed"
        surface.append(item)
    return {"surface": surface}


def test_value_is_monotonic_in_surface_size():
    assert hb.host_value(_state(200)) > hb.host_value(_state(20))


def test_value_zero_for_empty_or_junk_state():
    assert hb.host_value({}) == 0.0
    assert hb.host_value(None) == 0.0
    assert hb.host_value({"surface": []}) == 0.0


def test_sensitive_endpoints_outweigh_raw_volume():
    # 10 money endpoints beat 100 brochure pages — this is the whole point of
    # weighting, and the privy failure mode in one assertion.
    small_sensitive = hb.host_value(_state(10, sensitive=10))
    big_brochure = hb.host_value(_state(100))
    assert small_sensitive > big_brochure


def test_product_marker_adds_value():
    assert hb.host_value(_state(20, product=True)) > hb.host_value(_state(20))


def test_signal_score_is_one_term_not_the_whole_score():
    # A host with a strong triage signal but no surface must not outrank a host
    # with a large sensitive surface and no signal (D2).
    signal_only = hb.host_value(_state(0), signal_score=1.0)
    surface_only = hb.host_value(_state(100, sensitive=50))
    assert surface_only > signal_only


def test_allocate_floors_ceilings_and_sums():
    hosts = ["a", "b", "c", "d"]
    vals = {"a": 100.0, "b": 1.0, "c": 1.0, "d": 1.0}
    alloc = hb.allocate(hosts, 100, value_fn=lambda h: vals[h])
    assert sum(alloc.values()) <= 100
    assert all(alloc[h] >= 1 for h in hosts)            # floor
    assert alloc["a"] <= int(100 * HOST_BUDGET_MAX_SHARE)   # ceiling beats value
    assert alloc["b"] > 0 and alloc["c"] > 0 and alloc["d"] > 0


def test_allocate_is_deterministic():
    hosts = ["a", "b", "c"]
    vals = {"a": 3.0, "b": 3.0, "c": 1.0}   # tie between a and b
    first = hb.allocate(hosts, 30, value_fn=lambda h: vals[h])
    second = hb.allocate(list(reversed(hosts)), 30, value_fn=lambda h: vals[h])
    assert first == second


def test_allocate_degrades_when_budget_below_host_count():
    hosts = ["a", "b", "c", "d"]
    vals = {"a": 4.0, "b": 3.0, "c": 2.0, "d": 1.0}
    alloc = hb.allocate(hosts, 2, value_fn=lambda h: vals[h])
    assert sum(alloc.values()) == 2
    assert alloc["a"] == 1 and alloc["b"] == 1          # the two most valuable
    assert alloc["c"] == 0 and alloc["d"] == 0


def test_allocate_empty_inputs():
    assert hb.allocate([], 10, value_fn=lambda h: 1.0) == {}
    assert hb.allocate(["a"], 0, value_fn=lambda h: 1.0) == {"a": 0}


def test_single_host_gets_the_whole_budget():
    """The ceiling exists to stop one host starving the others. With one host there
    is nobody to starve, and capping it at 40% would silently shrink every
    single-host run's budget."""
    assert hb.allocate(["only"], 50, value_fn=lambda h: 3.0) == {"only": 50}


def test_reclaim_conserves_total_budget():
    alloc = {"a": 10, "b": 5, "c": 5}
    vals = {"b": 2.0, "c": 1.0}
    out = hb.reclaim(alloc, "a", 6, remaining=["b", "c"], value_fn=lambda h: vals[h])
    assert sum(out.values()) == sum(alloc.values())     # invariant
    assert out["a"] == 4
    assert out["b"] > 5 and out["c"] > 5                # redistributed by value
    assert out["b"] > out["c"]


def test_reclaim_never_takes_more_than_the_host_holds():
    alloc = {"a": 3, "b": 5}
    out = hb.reclaim(alloc, "a", 99, remaining=["b"], value_fn=lambda h: 1.0)
    assert out["a"] == 0
    assert sum(out.values()) == sum(alloc.values())


def test_reclaim_with_no_remaining_hosts_is_a_noop_on_others():
    alloc = {"a": 3, "b": 5}
    out = hb.reclaim(alloc, "a", 3, remaining=[], value_fn=lambda h: 1.0)
    assert out["a"] == 0 and out["b"] == 5


def test_privy_regression_product_hosts_get_budget():
    """The 2026-09-02 privy.io failure, as numbers. home carried a strong triage
    signal and a mid-sized surface; auth carried the largest surface in the run and
    got zero hunts. With allocation, home is capped and the product hosts are funded."""
    states = {"home": _state(161), "auth": _state(311), "dashboard": _state(188),
              "api": _state(132), "recovery": _state(132)}
    signals = {"home": 1.0, "auth": 0.0, "dashboard": 0.0, "api": 0.0, "recovery": 0.0}
    def value_fn(h):
        return hb.host_value(states[h], signal_score=signals[h])

    alloc = hb.allocate(list(states), 100, value_fn=value_fn)

    assert sum(alloc.values()) <= 100
    assert all(v >= 1 for v in alloc.values())              # every host funded
    assert alloc["home"] <= int(100 * HOST_BUDGET_MAX_SHARE)   # never 87% again
    assert alloc["auth"] >= 15 and alloc["dashboard"] >= 15
    assert alloc["home"] < alloc["auth"] + alloc["dashboard"]


def test_allocate_spreads_surplus_when_every_host_scores_zero():
    """A batch of hosts with no signal and no surface all score 0. The floor alone
    would hand out 3 of 30 hunts and call the budget spent — the same starvation
    this module exists to prevent, in the opposite direction."""
    hosts = ["a", "b", "c"]
    alloc = hb.allocate(hosts, 30, value_fn=lambda h: 0.0)
    assert sum(alloc.values()) > len(hosts)          # surplus was distributed
    assert sum(alloc.values()) <= 30
    assert all(alloc[h] >= 1 for h in hosts)
    assert max(alloc.values()) - min(alloc.values()) <= 1   # evenly


def test_allocate_redistributes_ceiling_overflow_instead_of_stranding_it():
    """Finding 4: with a heavily skewed value distribution, the whale's
    proportional share vastly exceeds the room the ceiling leaves it. Before the
    fix, that excess was simply dropped — most of `total` went unspent. After the
    fix, it is offered on to the many small hosts still under their own ceiling.

    20 hosts: one worth ~100x each of the other 19. Ceiling is
    max(min_per_host, int(total*max_share)) — with total=100 and the default
    max_share, the whale's un-redistributed share alone would strand roughly
    half of `total`. Assert a concrete lower bound proving redistribution
    happened, not merely "more than the floor"."""
    hosts = [f"h{i}" for i in range(20)]
    def value_fn(h):
        return 100.0 if h == "h0" else 1.0
    alloc = hb.allocate(hosts, 100, value_fn=value_fn)

    assert sum(alloc.values()) <= 100
    assert all(v >= HOST_BUDGET_MIN_PER_HOST for v in alloc.values())
    ceiling = max(HOST_BUDGET_MIN_PER_HOST, int(100 * HOST_BUDGET_MAX_SHARE))
    assert all(v <= ceiling for v in alloc.values())
    # Before the fix, the whale's overflow past the ceiling was dropped outright
    # and the small hosts only ever got their floor — stranding most of the
    # budget. After the fix the leftover is handed on, so total spend must clear
    # a bound well above what the floor-only allocation could reach.
    assert sum(alloc.values()) >= 80, (
        f"redistribution left too much of the budget stranded: {alloc}")
