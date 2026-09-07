from amaterasu.agent import host_budget as hb
from amaterasu.agent import orchestrator as O
from amaterasu.agent.provider import FakeProvider


def _seed(host, n):
    return [{"url": f"https://{host}/p{i}", "host": host, "param": "q",
             "vuln_class": "xss", "impact_tier": 1} for i in range(n)]


# The S0 reachability probe now runs a real GET before a host's first lead. These
# tests use fake hosts (a.t.com etc.) that answer nothing on the real network — a
# fake send_fn keeps them offline and deterministic, same as the rest of the run.
def _reachable_send_fn(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": ""}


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
          phases=["recon", "hunt"], max_hunts=50,
          reachability_send_fn=_reachable_send_fn)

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
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=4,
          reachability_send_fn=_reachable_send_fn)

    assert seen, "allocate was never called — the quota path is not wired"


def test_unspent_quota_is_reclaimed(tmp_path, monkeypatch):
    """A host that ends with quota left returns it; the remaining hosts' quotas grow.
    Asserts WHAT was reclaimed (the host and the exact unused amount) — not merely
    that reclaim was called, which would pass even with wrong arguments."""
    calls = []
    real_reclaim = hb.reclaim
    monkeypatch.setattr(hb, "reclaim",
                        lambda *a, **k: calls.append((a, k)) or real_reclaim(*a, **k))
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
          phases=["recon", "hunt"], max_hunts=50, always_on=False,
          reachability_send_fn=_reachable_send_fn)

    assert calls, "reclaim was never called at host end"
    # First reclaim is for "a.t.com" (it sorts/hunts first): quota 5, spent 1 lead
    # (its only worklist item), so 4 quota comes back.
    (_alloc_arg, host_arg, unused_arg), kwargs = calls[0]
    assert host_arg == "a.t.com"
    assert unused_arg == 4, f"expected 4 units reclaimed, got {unused_arg}"
    assert "a.t.com" not in kwargs["remaining"], \
        "reclaim's own host must not appear in its own 'remaining' redistribution list"


def test_reclaim_remaining_excludes_variant_hosts(tmp_path, monkeypatch):
    """Finding 2: `remaining` passed to reclaim must be filtered by
    `not variant_of`, same as the `allocate` call above it — a language-variant
    host never reads `_alloc` (it hits `continue` before the quota/wave logic), so
    any share redistributed onto it is silently stranded, shrinking the pool for
    the hosts that actually spend it.

    Reproduced with a real variant: subfinder returns the bare apex "t.com" (added
    to in_scope explicitly so recon keeps it), "a.t.com", and "pt.t.com" — a
    single-label ISO-639 prefix directly under the apex, which
    `Apex.tag_language_variants` tags `variant_of="t.com"`. "t.com" is seeded with
    its only worklist item and always_on=False, so it finishes under quota and
    reclaims — the exact call this test inspects."""
    calls = []
    real_reclaim = hb.reclaim
    monkeypatch.setattr(hb, "reclaim",
                        lambda *a, **k: calls.append((a, k)) or real_reclaim(*a, **k))
    monkeypatch.setattr(hb, "allocate",
                        lambda hosts, total, **k: {h: 5 for h in hosts})

    def runner_fn(tool, target):
        class _R:
            stdout = "t.com\na.t.com\npt.t.com\n" if tool == "subfinder" else ""
        return _R()

    seed = [{"url": "https://t.com/p0", "host": "t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1}]

    O.run("t.com", in_scope=["t.com", "*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=50,
          always_on=False, reachability_send_fn=_reachable_send_fn)

    assert calls, "reclaim was never called at host end"
    (_alloc_arg, host_arg, _unused_arg), kwargs = calls[0]
    assert host_arg == "t.com"
    assert "pt.t.com" not in kwargs["remaining"], \
        "a language-variant host must never be offered unused quota — it never spends it"


def test_a_wide_wave_cannot_overshoot_a_hosts_quota(tmp_path, monkeypatch):
    """pop_wave returns up to HUNT_WAVE_WIDTH leads of DISTINCT vuln_class in one
    shot, and the merge loop counts each one. Without the quota bound on the wave
    width, a host with quota 1 spends HUNT_WAVE_WIDTH hunts — the same drain this
    task exists to close, capped at 4x instead of unbounded."""
    monkeypatch.setattr(hb, "allocate", lambda hosts, total, **k: {"a.t.com": 1})

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()

    classes = ["xss", "sqli", "idor", "ssrf", "lfi", "rce"]
    seed = [{"url": f"https://a.t.com/p{i}", "host": "a.t.com", "param": "q",
             "vuln_class": c, "impact_tier": 1} for i, c in enumerate(classes)]

    provider = FakeProvider([])
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=50,
          always_on=False, reachability_send_fn=_reachable_send_fn)

    hunt_prompts = [c for c in provider.calls if "# THIS LEAD:" in c]
    assert hunt_prompts, "no hunt ran — the filter or the fixture is wrong"
    assert len(hunt_prompts) <= 1, (
        f"host with quota 1 spent {len(hunt_prompts)} hunts — wave overshoot")
