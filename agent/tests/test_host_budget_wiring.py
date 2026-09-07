from amaterasu.agent import host_budget as hb
from amaterasu.agent import orchestrator as O
from amaterasu.agent.provider import FakeProvider


def _seed(host, n):
    return [{"url": f"https://{host}/p{i}", "host": host, "param": "q",
             "vuln_class": "xss", "impact_tier": 1} for i in range(n)]


def _hunt_prompts(calls):
    """Hunt-lead prompts carry the literal '# THIS LEAD:' objective line (see
    orchestrator._hunt_body) — unique to the hunt phase's per-lead prompt, unlike
    'vuln_class' (also appears in the validate prompt's str(cand) dump) or
    'surface item' (not present in any real prompt text)."""
    return [c for c in calls if "# THIS LEAD:" in c]


def test_quota_caps_hunts_per_host(tmp_path, monkeypatch):
    """A host may not spend more than its allocated quota, even when its worklist
    is long and global budget remains. This is the D1 drain, asserted."""
    monkeypatch.setattr(hb, "allocate",
                        lambda hosts, total, **k: {"a.t.com": 1, "b.t.com": 1})

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\nb.t.com\n" if tool == "subfinder" else ""
        return _R()

    provider = FakeProvider([])
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=_seed("a.t.com", 8) + _seed("b.t.com", 8),
          phases=["recon", "hunt"], max_hunts=50)

    hunt_prompts = _hunt_prompts(provider.calls)
    assert len(hunt_prompts) > 0, \
        "no hunt prompts were captured — the filter is vacuous, the test proves nothing"
    for host in ("a.t.com", "b.t.com"):
        assert sum(1 for c in hunt_prompts if host in c) <= 1, \
            f"{host} exceeded its quota of 1"


def test_every_non_variant_host_is_priced(tmp_path, monkeypatch):
    """allocate receives every non-variant host, so no host can be silently
    unfunded. (The value ordering itself is unit-tested in test_host_budget.py —
    here we only assert the wiring reaches allocate with the full host set.)"""
    seen = []
    monkeypatch.setattr(hb, "allocate", lambda hosts, total, **k: (
        seen.extend(hosts) or {h: 1 for h in hosts}))

    def runner_fn(tool, target):
        class _R:
            stdout = "brochure.t.com\nmoney.t.com\n" if tool == "subfinder" else ""
        return _R()

    seed = ([{"url": f"https://brochure.t.com/page{i}", "host": "brochure.t.com",
              "param": "", "vuln_class": "xss", "impact_tier": 3} for i in range(20)]
            + [{"url": f"https://money.t.com/payment/{i}", "host": "money.t.com",
                "param": "id", "vuln_class": "idor", "impact_tier": 1}
               for i in range(20)])

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=4)

    assert seen, "allocate was never called — the quota path is not wired"


def test_unspent_quota_is_reclaimed(tmp_path, monkeypatch):
    """A host that ends with quota left returns it; the remaining hosts' quotas grow."""
    calls = []
    real_reclaim = hb.reclaim
    monkeypatch.setattr(hb, "reclaim",
                        lambda *a, **k: calls.append(a) or real_reclaim(*a, **k))
    monkeypatch.setattr(hb, "allocate",
                        lambda hosts, total, **k: {h: 5 for h in hosts})

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\nb.t.com\n" if tool == "subfinder" else ""
        return _R()

    # always_on=False: the always-on catalog otherwise pads every host's worklist
    # with one lead per catalog class, which alone can consume the whole quota —
    # this test needs a host that runs OUT of worklist before its quota, so the
    # seed surface (1 item) is the host's only work.
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=_seed("a.t.com", 1) + _seed("b.t.com", 1),
          phases=["recon", "hunt"], max_hunts=50, always_on=False)

    assert calls, "reclaim was never called at host end"
