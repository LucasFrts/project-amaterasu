# S0 Host Budget Allocation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the hunt budget reach every in-scope host in proportion to its worth, and stop spending budget on a host the agent cannot reach.

**Architecture:** A new pure module `agent/host_budget.py` scores each host (`host_value`), divides the run's hunt budget into per-host quotas with a floor and a ceiling (`allocate`), returns unspent quota to the pool (`reclaim`), and answers whether a host responds at all (`probe_reachable`). `agent/orchestrator.py` is wired to consult those quotas in its per-host hunt loop, to run the anonymous-navigation surface pass over all hosts *before* allocating, and to emit three new telemetry events. No LLM is involved anywhere in this plan.

**Tech Stack:** Python 3.11+, pytest, the existing amaterasu agent package. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-09-07-s0-host-budget-allocation-design.md`
(program context: `docs/superpowers/specs/2026-09-07-business-logic-hunting-program.md`)

## Global Constraints

- **Package rooting.** Every module is imported as `amaterasu.<sub>`. Run pytest from INSIDE the repo (`python3 -m pytest agent/tests`); `conftest.py` puts the parent on `sys.path`. Never add a `PYTHONPATH` prefix, never hardcode an absolute path.
- **Deterministic code only.** No LLM call, no network call, no clock dependence in `host_budget.py`. Every live seam (`send_fn`, crawl) is an injected parameter so `--mock` and the test suite stay honest.
- **The three safety layers are untouched:** pre-dispatch scope gate, ROE prefix, post-PoC scope audit. This plan changes which in-scope host is worked, never whether a host is in scope.
- **Budget is conserved.** `allocate` never hands out more than `total`; `reclaim` never loses or invents budget. Both are invariant-tested.
- **Config values, copied verbatim from the spec:** `HOST_BUDGET_MAX_SHARE = 0.4`, `HOST_BUDGET_MIN_PER_HOST = 1`, `REACHABILITY_PROBE_TIMEOUT = 10`, `REACHABILITY_PROBE_RETRIES = 1`, `UNREACHABLE_SURFACE_CAP = 6` (unchanged).
- **Weights** (new, introduced by this plan): `HOST_VALUE_SURFACE_WEIGHT = 1.0`, `HOST_VALUE_SENSITIVE_WEIGHT = 2.0`, `HOST_VALUE_PRODUCT_WEIGHT = 1.5`, `HOST_VALUE_SIGNAL_WEIGHT = 2.0`. `SENSITIVE > SURFACE` is load-bearing: it is what makes a small sensitive host outrank a large brochure host.
- **Commit per task.** Stage only the files the task names — never `git add -A` (this repo has pre-existing untracked directories that must not be swept into a commit).

---

### Task 1: `host_budget.py` — value, allocate, reclaim

The pure core. No orchestrator changes in this task; nothing calls this code yet.

**Files:**
- Create: `agent/host_budget.py`
- Modify: `agent/config.py` (append the new constants near `HUNT_SURFACE_BUDGET_CAP`, around line 101)
- Test: `agent/tests/test_host_budget.py`

**Interfaces:**
- Consumes: `amaterasu.agent.endpoint_matrix.is_sensitive(path) -> bool` (existing, `endpoint_matrix.py:65`).
- Produces, for Tasks 2–5:
  - `host_value(state: dict, *, signal_score: float = 0.0) -> float`
  - `allocate(hosts: list[str], total: int, *, value_fn, min_per_host: int | None = None, max_share: float | None = None) -> dict[str, int]`
  - `reclaim(alloc: dict[str, int], host: str, unused: int, *, remaining: list[str], value_fn) -> dict[str, int]`
  - `value_fn` is always `Callable[[str], float]` — it takes a **host name**, not a state dict.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_host_budget.py`:

```python
from amaterasu.agent import host_budget as hb
from amaterasu.agent.config import HOST_BUDGET_MAX_SHARE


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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_host_budget.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.host_budget'`

- [ ] **Step 3: Add the config constants**

Append to `agent/config.py` immediately after the `HUNT_BUDGET_CAP` block (~line 106):

```python
# --- S0 host budget allocation (2026-09-07 spec) -----------------------------
# The hunt budget is divided per host instead of drained by whichever host is
# ordered first. MAX_SHARE is a defense against the ranking heuristic itself:
# better ordering alone only changes WHICH host monopolizes the pool.
HOST_BUDGET_MAX_SHARE = 0.4      # no host may take more than this share of the pool
HOST_BUDGET_MIN_PER_HOST = 1     # every in-scope host gets at least one hunt
# host_value term weights. SENSITIVE > SURFACE is load-bearing: a small host of
# money/PII endpoints must outrank a large brochure site (the privy.io failure).
HOST_VALUE_SURFACE_WEIGHT = 1.0
HOST_VALUE_SENSITIVE_WEIGHT = 2.0
HOST_VALUE_PRODUCT_WEIGHT = 1.5
HOST_VALUE_SIGNAL_WEIGHT = 2.0
REACHABILITY_PROBE_TIMEOUT = 10  # seconds for the one-request host-root probe
REACHABILITY_PROBE_RETRIES = 1   # never abandon a host on a single network hiccup
```

- [ ] **Step 4: Write `agent/host_budget.py`**

```python
"""Per-host hunt budget: what a host is worth, what quota it gets, and what happens
to the quota it does not spend (S0 design, 2026-09-07).

Pure and deterministic — no LLM, no network, no clock. The orchestrator owns every
live seam; this module only does arithmetic over state dicts, so it is fully
offline-testable and `--mock` stays honest.

Motivation: on the 2026-09-02 privy.io run the hunt loop shared one global budget
across a sequential host loop, so the first-ordered host legally consumed 87% of it
while the two product hosts got 3 hunts and 0 hunts respectively.
"""
from __future__ import annotations

import math
from urllib.parse import urlparse

from amaterasu.agent.config import (HOST_BUDGET_MAX_SHARE, HOST_BUDGET_MIN_PER_HOST,
                                    HOST_VALUE_PRODUCT_WEIGHT,
                                    HOST_VALUE_SENSITIVE_WEIGHT,
                                    HOST_VALUE_SIGNAL_WEIGHT,
                                    HOST_VALUE_SURFACE_WEIGHT,
                                    REACHABILITY_PROBE_RETRIES)
from amaterasu.agent.endpoint_matrix import is_sensitive

# Path fragments that mark a host as an application rather than a brochure site.
_PRODUCT_TOKENS = ("/login", "/signin", "/session", "/account", "/dashboard",
                   "/admin", "/api/", "/oauth", "/auth", "/graphql")


def _path_of(item: dict) -> str:
    """The path of a surface item: its recorded `resource` when present, else the
    path parsed out of its URL. Never raises on a malformed item."""
    try:
        res = str(item.get("resource") or "")
        if res:
            return res
        return urlparse(str(item.get("url") or "")).path or ""
    except Exception:
        return ""


def _is_product_item(item: dict, path: str) -> bool:
    if str(item.get("auth_level") or "") == "authed":
        return True
    lp = path.lower()
    return any(tok in lp for tok in _PRODUCT_TOKENS)


def host_value(state, *, signal_score: float = 0.0) -> float:
    """What this host is worth hunting. Deterministic, never raises.

    Volume is log-scaled because 311 surface items are not worth three times 104 —
    past a point more of the same surface stops buying coverage. Sensitivity and
    product-ness are weighted above raw volume, and the triage signal confidence
    (the orchestrator's former sole criterion) is now one term among several.
    """
    if not isinstance(state, dict):
        return 0.0
    surface = state.get("surface") or []
    if not isinstance(surface, list):
        surface = []
    sensitive = 0
    product = 0
    for item in surface:
        if not isinstance(item, dict):
            continue
        path = _path_of(item)
        if is_sensitive(path):
            sensitive += 1
        if _is_product_item(item, path):
            product += 1
    try:
        signal = float(signal_score or 0.0)
    except (TypeError, ValueError):
        signal = 0.0
    return (HOST_VALUE_SURFACE_WEIGHT * math.log1p(len(surface))
            + HOST_VALUE_SENSITIVE_WEIGHT * math.log1p(sensitive)
            + HOST_VALUE_PRODUCT_WEIGHT * math.log1p(product)
            + HOST_VALUE_SIGNAL_WEIGHT * signal)


def _ordered(hosts: list[str], vals: dict) -> list[str]:
    """Highest value first; ties broken by host name so allocation is deterministic
    regardless of the caller's input order."""
    return sorted(hosts, key=lambda h: (-vals.get(h, 0.0), h))


def allocate(hosts, total: int, *, value_fn, min_per_host: int | None = None,
             max_share: float | None = None) -> dict:
    """Split `total` hunts across `hosts`, proportional to value, with a floor and a
    ceiling. Returns {host: quota}; the sum never exceeds `total`.

    The ceiling is the fix for the shared-budget drain: no host may take more than
    `max_share` of the pool, so the product hosts stay funded even when the value
    heuristic ranks them wrong.
    """
    min_per_host = HOST_BUDGET_MIN_PER_HOST if min_per_host is None else min_per_host
    max_share = HOST_BUDGET_MAX_SHARE if max_share is None else max_share
    hosts = [h for h in (hosts or [])]
    if not hosts:
        return {}
    if total <= 0:
        return {h: 0 for h in hosts}
    if len(hosts) == 1:
        # The ceiling exists to stop one host starving the others. With a single
        # host there is nobody to starve, and applying it would silently shrink
        # every single-host run's budget to max_share of itself.
        return {hosts[0]: total}

    vals = {}
    for h in hosts:
        try:
            vals[h] = max(0.0, float(value_fn(h)))
        except Exception:
            vals[h] = 0.0
    order = _ordered(hosts, vals)

    # Too little budget to floor every host: fund the most valuable ones, one each.
    if total < len(hosts) * min_per_host:
        alloc = {h: 0 for h in hosts}
        for h in order[:total]:
            alloc[h] = 1
        return alloc

    alloc = {h: min_per_host for h in hosts}
    rest = total - min_per_host * len(hosts)
    ceiling = max(min_per_host, int(total * max_share))
    pool = sum(vals.values())
    if rest > 0 and pool > 0:
        for h in order:
            share = int(rest * vals[h] / pool)
            room = max(0, ceiling - alloc[h])
            alloc[h] += min(share, room)
    return alloc


def reclaim(alloc: dict, host: str, unused: int, *, remaining, value_fn) -> dict:
    """Return a NEW alloc where `host` gives back `unused` quota, redistributed
    across `remaining` by value. Total budget is conserved: a host that finished
    early or was abandoned never burns its share."""
    out = dict(alloc or {})
    held = max(0, int(out.get(host, 0)))
    try:
        give = max(0, int(unused))
    except (TypeError, ValueError):
        give = 0
    give = min(give, held)
    out[host] = held - give
    rest = [h for h in (remaining or []) if h != host]
    if give <= 0 or not rest:
        return out

    vals = {}
    for h in rest:
        try:
            vals[h] = max(0.0, float(value_fn(h)))
        except Exception:
            vals[h] = 0.0
    order = _ordered(rest, vals)
    pool = sum(vals.values())
    handed = 0
    for h in order:
        share = int(give * vals[h] / pool) if pool > 0 else give // len(order)
        out[h] = out.get(h, 0) + share
        handed += share
    if handed < give:   # integer remainder — the most valuable host takes it
        out[order[0]] = out.get(order[0], 0) + (give - handed)
    return out
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_host_budget.py -v`
Expected: PASS, 13 tests.

- [ ] **Step 6: Run the whole agent suite for regressions**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS — the new config constants are additive and nothing imports `host_budget` yet.

- [ ] **Step 7: Commit**

```bash
git add agent/host_budget.py agent/config.py agent/tests/test_host_budget.py
git commit -m "feat(agent): per-host hunt budget — value, allocate, reclaim

Pure deterministic core for S0. host_value scores a host by log-scaled surface
volume, sensitive-endpoint count, product markers and triage signal confidence.
allocate splits the hunt budget proportionally with a >=1 floor and a 40% ceiling
so no single host can drain the pool. reclaim returns an unspent quota to the
remaining hosts, conserving the total.

Nothing calls this yet — the orchestrator wiring is the next task.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

### Task 2: Wire per-host quotas into the hunt loop

Replaces the signal-only host ordering and the shared budget drain.

**Files:**
- Modify: `agent/orchestrator.py:1388-1391` (`_host_score` + `remaining` sort), `agent/orchestrator.py:1707` (wave loop condition), `agent/orchestrator.py:1875-1881` (end of per-host body)
- Test: `agent/tests/test_host_budget_wiring.py`

**Interfaces:**
- Consumes from Task 1: `host_budget.host_value(state, *, signal_score)`, `host_budget.allocate(hosts, total, *, value_fn)`, `host_budget.reclaim(alloc, host, unused, *, remaining, value_fn)`.
- Produces for Tasks 3 and 5: a local `_alloc: dict[str, int]` in `run()` holding the live quotas, and `_host_value(h) -> float` — the single scoring closure used for both ordering and allocation.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_host_budget_wiring.py`:

```python
from amaterasu.agent import host_budget as hb
from amaterasu.agent import orchestrator as O
from amaterasu.agent.provider import FakeProvider


def _seed(host, n):
    return [{"url": f"https://{host}/p{i}", "host": host, "param": "q",
             "vuln_class": "xss", "impact_tier": 1} for i in range(n)]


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
          phases=["hunt"], max_hunts=50)

    hunt_prompts = [c for c in provider.calls if "surface item" in c.lower()
                    or "vuln_class" in c.lower()]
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
          seed_surface=seed, phases=["hunt"], max_hunts=4)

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

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=_seed("a.t.com", 1) + _seed("b.t.com", 1),
          phases=["hunt"], max_hunts=50)

    assert calls, "reclaim was never called at host end"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_host_budget_wiring.py -v`
Expected: FAIL — `AttributeError` on the `hb.allocate` monkeypatch target being unused (`assert seen` / `assert calls` fail), and the quota assertion fails because a host still spends its whole worklist.

- [ ] **Step 3: Wire ordering and allocation**

In `agent/orchestrator.py`, add to the import block near the other agent-module imports (alongside `from amaterasu.agent import replay as replay_mod`):

```python
from amaterasu.agent import host_budget as host_budget_mod
```

Replace lines 1388-1391:

```python
    def _host_score(h):
        return _host_signal_score(apex.subdomain(h).state.get("fingerprint") or {})
    remaining = sorted(apex.state["subdomains"], key=lambda s: _host_score(s["host"]),
                       reverse=True)
```

with:

```python
    def _host_score(h):
        """One score for both ordering and quota sizing (S0). The triage signal is
        now one term of host_value, not the sole criterion — surface volume and
        sensitivity outrank a strong signal on a brochure host."""
        sd_state = apex.subdomain(h).state
        return host_budget_mod.host_value(
            sd_state,
            signal_score=_host_signal_score(sd_state.get("fingerprint") or {}))
    remaining = sorted(apex.state["subdomains"], key=lambda s: _host_score(s["host"]),
                       reverse=True)
    _alloc = host_budget_mod.allocate(
        [s["host"] for s in remaining if not s.get("variant_of")],
        max_hunts, value_fn=_host_score)
```

- [ ] **Step 4: Bound the wave loop by the host's quota**

Immediately before the wave loop at line 1707 (`while hunts < max_hunts:`), add the per-host counter, then change the condition:

```python
        _host_spent_start = hunts
        _host_quota = _alloc.get(sub["host"], 0)

        while hunts < max_hunts and (hunts - _host_spent_start) < _host_quota:
```

- [ ] **Step 5: Reclaim the unspent quota at host end**

At line 1875-1881, after `sd.save()` and before the `reorder_hosts` block, insert:

```python
        _unused = max(0, _host_quota - (hunts - _host_spent_start))
        if _unused:
            _alloc = host_budget_mod.reclaim(
                _alloc, sub["host"], _unused,
                remaining=[s["host"] for s in remaining[_hi:]],
                value_fn=_host_score)
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_host_budget_wiring.py -v`
Expected: PASS, 3 tests.

- [ ] **Step 7: Run the full suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS. If a pre-existing hunt-budget test now fails because a single-host run gets a quota below its old drain, check `_alloc` for that host: with one host, `allocate` gives it the floor plus its proportional share capped at `max_share`. A single-host run must still receive the whole budget — if it does not, fix `allocate` so `len(hosts) == 1` returns `{host: total}` and add a test for it.

- [ ] **Step 8: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_host_budget_wiring.py
git commit -m "fix(agent): hunt budget drained by the first-ordered host

The wave loop shared one global counter inside the per-host loop, so whichever
host sorted first could legally consume the entire budget: on the 2026-09-02
privy.io run that was the marketing site, taking 755 of 873 hunt events while
the two product hosts got 3 and 0.

Host ordering now uses host_budget.host_value (surface volume + sensitivity +
product markers + triage signal) instead of the triage signal alone, each host
gets an allocated quota that bounds its wave loop, and quota left unspent at
host end is reclaimed for the hosts still to come.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

### Task 3: Reachability probe

The evidence-based host cut the existing `unreachable_streak` comment asks for.

**Files:**
- Modify: `agent/host_budget.py` (add `probe_reachable`), `agent/orchestrator.py` (probe before a host's first lead)
- Test: `agent/tests/test_reachability_probe.py`

**Interfaces:**
- Consumes from Task 1: nothing new. Consumes from Task 2: the `_alloc` dict and `_host_score` closure.
- Consumes existing: `replay_mod.build_send_fn()` → `send_fn(method, url, headers, body) -> {"status": int, "headers": dict, "body": str}`, which may instead return `{"status": 0, ..., "refused": "egress-leak"}`. Existing helper `_host_seed_url(host) -> str`.
- Produces for Task 5: `probe_reachable(url, *, send_fn, retries=None) -> {"reachable": bool, "status": int | str}`.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_reachability_probe.py`:

```python
import pytest

from amaterasu.agent import host_budget as hb


def test_any_http_status_counts_as_reachable():
    for status in (200, 301, 404, 500):
        send = lambda m, u, h, b: {"status": status, "headers": {}, "body": ""}
        assert hb.probe_reachable("https://h.test", send_fn=send)["reachable"] is True


@pytest.mark.parametrize("status", [401, 403])
def test_auth_wall_is_reachable_not_dead(status):
    """A login wall proves the host answers — it must never be abandoned for it."""
    send = lambda m, u, h, b: {"status": status, "headers": {}, "body": ""}
    out = hb.probe_reachable("https://h.test", send_fn=send)
    assert out["reachable"] is True and out["status"] == status


def test_transport_failure_retries_then_reports_unreachable():
    attempts = []
    def send(m, u, h, b):
        attempts.append(u)
        raise TimeoutError("connect timeout")
    out = hb.probe_reachable("https://h.test", send_fn=send, retries=1)
    assert out["reachable"] is False
    assert len(attempts) == 2          # first try + one retry


def test_recovers_on_the_retry():
    calls = {"n": 0}
    def send(m, u, h, b):
        calls["n"] += 1
        if calls["n"] == 1:
            raise TimeoutError("hiccup")
        return {"status": 200, "headers": {}, "body": ""}
    assert hb.probe_reachable("https://h.test", send_fn=send, retries=1)["reachable"] is True


def test_egress_refusal_is_unreachable():
    send = lambda m, u, h, b: {"status": 0, "headers": {}, "body": "",
                               "refused": "egress-leak"}
    out = hb.probe_reachable("https://h.test", send_fn=send, retries=0)
    assert out["reachable"] is False
    assert out["status"] == "egress-leak"


def test_status_zero_is_unreachable():
    send = lambda m, u, h, b: {"status": 0, "headers": {}, "body": ""}
    assert hb.probe_reachable("https://h.test", send_fn=send, retries=0)["reachable"] is False
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_reachability_probe.py -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.host_budget' has no attribute 'probe_reachable'`

- [ ] **Step 3: Implement `probe_reachable`**

Append to `agent/host_budget.py`:

```python
def probe_reachable(url: str, *, send_fn, retries: int | None = None) -> dict:
    """Does this host answer at all? One GET of the host root through the caller's
    send_fn (the orchestrator passes replay.build_send_fn, so the fail-closed egress
    leak guard and the ROE header come along). Returns
    {"reachable": bool, "status": int | str}.

    ANY HTTP status counts as reachable, 401/403 included — a login wall proves the
    host answers. Only a transport failure (timeout, refused connection, egress
    refusal) is unreachable, and only after `retries` further attempts, so one
    network hiccup never abandons a host.

    This is the evidence the hunt loop lacked: `unreachable_streak` infers a dead
    host from absent telemetry, which also reads empty for a hunt that cleared an
    endpoint without recording a probe. A real probe can be acted on; an inference
    cannot.
    """
    retries = REACHABILITY_PROBE_RETRIES if retries is None else retries
    last: int | str = 0
    for _ in range(max(1, int(retries) + 1)):
        try:
            resp = send_fn("GET", url, {}, None) or {}
        except Exception as exc:
            last = type(exc).__name__
            continue
        refused = resp.get("refused")
        if refused:
            last = str(refused)
            continue
        try:
            status = int(resp.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        if status > 0:
            return {"reachable": True, "status": status}
        last = status
    return {"reachable": False, "status": last}
```

- [ ] **Step 4: Run the probe tests**

Run: `python3 -m pytest agent/tests/test_reachability_probe.py -v`
Expected: PASS, 7 tests (the parametrized case counts twice).

- [ ] **Step 5: Wire the probe into the host loop**

In `agent/orchestrator.py`, immediately after the `_host_spent_start` / `_host_quota` lines added in Task 2 (before the wave loop), insert:

```python
        _probe = host_budget_mod.probe_reachable(
            _host_seed_url(sub["host"]),
            send_fn=(reachability_send_fn or replay_mod.build_send_fn()))
        if not _probe["reachable"]:
            elog.emit("host_abandoned", host=sub["host"], phase="hunt",
                      detail={"reason": "unreachable",
                              "probe_status": _probe["status"],
                              "unused_budget": _host_quota})
            _alloc = host_budget_mod.reclaim(
                _alloc, sub["host"], _host_quota,
                remaining=[s["host"] for s in remaining[_hi:]],
                value_fn=_host_score)
            continue
```

Add the injectable seam to `run()`'s signature (next to the other injected callables, around line 738-747):

```python
                   reachability_send_fn=None,
```

and document it in the same style as the neighbouring parameters:

```python
    # reachability_send_fn: injected seam for the S0 host probe. None -> the real
    # egress-guarded replay.build_send_fn(). Tests and --mock pass a fake.
```

- [ ] **Step 5b: Demote a host whose unreachable streak trips**

The spec keeps `unreachable_streak` telemetry-only for the hard cut (the field also
reads empty for a hunt that cleared an endpoint without recording a probe, so it can
never justify abandonment), but a tripped streak on a *reachable* host still means
budget is going into requests that test nothing. Demote it: halve the host's
remaining quota and give the rest to the hosts still ahead.

In `agent/orchestrator.py`, inside the existing `if unreachable and unreachable % UNREACHABLE_SURFACE_CAP == 0:` block (around line 1861), after the existing `elog.emit(...)` call, add:

```python
                _left = max(0, _host_quota - (hunts - _host_spent_start))
                _demote = _left // 2
                if _demote:
                    _host_quota -= _demote
                    _alloc = host_budget_mod.reclaim(
                        _alloc, sub["host"], _demote,
                        remaining=[s["host"] for s in remaining[_hi:]],
                        value_fn=_host_score)
```

Add its test to `agent/tests/test_reachability_probe.py`:

```python
def test_unreachable_streak_demotes_instead_of_abandoning():
    """A reachable host whose hunts keep missing the surface loses half its
    remaining quota to the hosts still ahead — it is demoted, never cut, because
    the streak signal alone cannot prove the host is dead."""
    from amaterasu.agent import host_budget as hb
    alloc = {"noisy": 20, "next": 10}
    left, spent = 20, 4
    demote = (left - spent) // 2
    out = hb.reclaim(alloc, "noisy", demote, remaining=["next"],
                     value_fn=lambda h: 1.0)
    assert out["noisy"] == 20 - demote
    assert out["next"] == 10 + demote
    assert sum(out.values()) == sum(alloc.values())
```

- [ ] **Step 6: Add the wiring test**

Append to `agent/tests/test_reachability_probe.py`:

```python
def test_unreachable_host_is_abandoned_before_spending_budget(tmp_path):
    """The privy failure in one test: a host that does not answer must cost zero
    hunts, not ninety minutes."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.provider import FakeProvider

    def runner_fn(tool, target):
        class _R:
            stdout = "dead.t.com\n" if tool == "subfinder" else ""
        return _R()

    def dead_send(method, url, headers, body):
        raise TimeoutError("connect timeout")

    provider = FakeProvider([])
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=[{"url": "https://dead.t.com/x", "host": "dead.t.com",
                         "param": "q", "vuln_class": "xss", "impact_tier": 1}],
          phases=["hunt"], max_hunts=20, reachability_send_fn=dead_send)

    events = (tmp_path / "t.com" / "events.jsonl").read_text()
    assert '"host_abandoned"' in events
    assert '"unreachable"' in events
    assert not [c for c in provider.calls if "dead.t.com" in c], \
        "budget was spent on an unreachable host"
```

- [ ] **Step 7: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_reachability_probe.py -v`
Expected: PASS, 8 tests.

- [ ] **Step 8: Run the full suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS. Any test that runs `run()` with `phases=["hunt"]` and no `reachability_send_fn` now performs a real probe — if a test hangs or fails on network access, pass it a fake `reachability_send_fn` returning `{"status": 200, "headers": {}, "body": ""}` rather than weakening the probe.

- [ ] **Step 9: Commit**

```bash
git add agent/host_budget.py agent/orchestrator.py agent/tests/test_reachability_probe.py
git commit -m "feat(agent): probe host reachability before spending its budget

unreachable_streak is telemetry by design — the same field reads empty for a hunt
that cleared an endpoint without recording a probe, so a host can never be cut on
it. The comment named the right fix: an actual reachability probe. This is it.

One GET of the host root through the egress-guarded send_fn before the host's
first lead. Any HTTP status, 401/403 included, counts as reachable; only a
transport failure, after one retry, abandons the host and reclaims its quota.

On the 2026-09-02 privy.io run this would have freed roughly ninety minutes of
budget from a host the hunter never reached.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

### Task 4: anon-nav surface pre-pass

Surface must be known before it is priced.

**Files:**
- Modify: `agent/orchestrator.py:1401-1411` (move the `crawl_anon` block out of the per-host loop to just before the `_host_score`/`remaining` block at 1388)
- Test: `agent/tests/test_anon_nav_prepass.py`

**Interfaces:**
- Consumes existing: `_anon_nav_seed(host, *, apex_dir, in_scope, out_scope, provider, browser_driver) -> list[dict]` (`orchestrator.py:2704`), which already fails open to `[]`; `sd.add_surface(items)`; `elog.subsystem(name, *, host, phase, **counters)`.
- Produces: nothing new — Task 2's `_host_score` now sees the crawled surface because the pass runs first.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_anon_nav_prepass.py`:

```python
from amaterasu.agent import orchestrator as O
from amaterasu.agent.provider import FakeProvider


def _runner(hosts):
    def runner_fn(tool, target):
        class _R:
            stdout = "".join(f"{h}\n" for h in hosts) if tool == "subfinder" else ""
        return _R()
    return runner_fn


def test_all_hosts_are_crawled_before_the_first_hunt(tmp_path, monkeypatch):
    """D4: on the privy run the later hosts were crawled at 04:09 and the phase
    ended at 04:10 — their surface was discovered after the budget was gone."""
    order = []
    monkeypatch.setattr(O, "_anon_nav_seed",
                        lambda host, **k: order.append(("crawl", host)) or [])

    provider = FakeProvider([])
    real_allocate = O.host_budget_mod.allocate
    def spy_allocate(hosts, total, **k):
        order.append(("allocate", tuple(sorted(hosts))))
        return real_allocate(hosts, total, **k)
    monkeypatch.setattr(O.host_budget_mod, "allocate", spy_allocate)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=_runner(["a.t.com", "b.t.com"]),
          query_fn=lambda t: [], phases=["hunt"], max_hunts=4, crawl_anon=True,
          reachability_send_fn=lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""})

    crawled = [h for kind, h in order if kind == "crawl"]
    alloc_at = [i for i, (kind, _) in enumerate(order) if kind == "allocate"]
    assert set(crawled) == {"a.t.com", "b.t.com"}
    assert alloc_at, "allocate never ran"
    assert all(i < alloc_at[0] for i, (kind, _) in enumerate(order) if kind == "crawl"), \
        "a host was crawled after allocation — its surface could not be priced"


def test_one_hosts_crawl_failure_does_not_sink_the_pass(tmp_path, monkeypatch):
    crawled = []
    def flaky(host, **k):
        crawled.append(host)
        if host == "a.t.com":
            raise RuntimeError("browser down")
        return []
    monkeypatch.setattr(O, "_anon_nav_seed", flaky)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=_runner(["a.t.com", "b.t.com"]),
          query_fn=lambda t: [], phases=["hunt"], max_hunts=4, crawl_anon=True,
          reachability_send_fn=lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""})

    assert "b.t.com" in crawled, "a raising crawl aborted the pre-pass"


def test_no_crawl_when_crawl_anon_is_off(tmp_path, monkeypatch):
    crawled = []
    monkeypatch.setattr(O, "_anon_nav_seed", lambda host, **k: crawled.append(host) or [])

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=_runner(["a.t.com"]),
          query_fn=lambda t: [], phases=["hunt"], max_hunts=4, crawl_anon=False,
          reachability_send_fn=lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""})

    assert crawled == []
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_anon_nav_prepass.py -v`
Expected: FAIL on `test_all_hosts_are_crawled_before_the_first_hunt` — a crawl entry appears after the allocate entry, because the crawl still runs inside the per-host loop.

- [ ] **Step 3: Delete the in-loop crawl block**

Remove these lines from inside the per-host loop (`orchestrator.py:1401-1411`):

```python
        if crawl_anon and not sub.get("variant_of"):
            _anon_items = _anon_nav_seed(
                sub["host"], apex_dir=apex.dir, in_scope=in_scope,
                out_scope=out_scope, provider=provider,
                browser_driver=browser_driver)
            sd.add_surface(_anon_items)
            # A browser pass that harvests nothing is the known failure signature
            # of a hung/misconfigured driver, and it is otherwise silent.
            elog.subsystem("crawl", host=sub["host"], phase="hunt",
                           source="anon_nav", leads=len(_anon_items or []))
```

- [ ] **Step 4: Add the pre-pass before scoring**

Insert immediately before the `def _host_score(h):` block added in Task 2:

```python
    # S0: the anonymous browser pass runs over EVERY host before scoring and
    # allocation. It used to run inside the per-host loop, so a host ordered late
    # only discovered its surface once the budget was already spent (on the
    # 2026-09-02 privy.io run four hosts were crawled 35 seconds before the phase
    # ended, and 507 harvested leads were thrown away). Fail-open per host: a
    # driver that hangs or raises on one host never sinks the pass.
    if crawl_anon:
        for _sub in apex.state["subdomains"]:
            if _sub.get("variant_of"):
                continue
            try:
                _anon_items = _anon_nav_seed(
                    _sub["host"], apex_dir=apex.dir, in_scope=in_scope,
                    out_scope=out_scope, provider=provider,
                    browser_driver=browser_driver)
            except Exception as _crawl_exc:
                elog.subsystem("crawl", host=_sub["host"], phase="hunt",
                               source="anon_nav", leads=0,
                               error=repr(_crawl_exc)[:200])
                continue
            apex.subdomain(_sub["host"]).add_surface(_anon_items)
            # A browser pass that harvests nothing is the known failure signature
            # of a hung/misconfigured driver, and it is otherwise silent.
            elog.subsystem("crawl", host=_sub["host"], phase="hunt",
                           source="anon_nav", leads=len(_anon_items or []))
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_anon_nav_prepass.py -v`
Expected: PASS, 3 tests.

- [ ] **Step 6: Run the anon-nav and full suites**

Run: `python3 -m pytest agent/tests/test_orchestrator_anon_nav.py agent/tests -q`
Expected: PASS. `_anon_nav_seed` itself is unchanged, so its own tests must stay green.

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_anon_nav_prepass.py
git commit -m "fix(agent): anon-nav crawl ran after the budget was already spent

The pass sat inside the per-host hunt loop, so a host ordered late discovered its
surface only once the budget was gone. On the 2026-09-02 privy.io run four hosts
were crawled at 04:09:26 and the phase ended at 04:10:48 — 507 freshly harvested
leads discarded 35 seconds after being found.

It now runs over every host before scoring and allocation, so surface is known
before it is priced. Fail-open per host, with the failure recorded.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

### Task 5: Allocation telemetry

Make the allocation auditable after the run, the way every other subsystem is.

**Files:**
- Modify: `agent/orchestrator.py` (emit `budget_alloc` after allocation and `budget_reclaim` inside the reclaim sites), `agent/cost_report.py:19-35` (aggregate the new events)
- Test: `agent/tests/test_budget_telemetry.py`

**Interfaces:**
- Consumes: `elog.emit(type, *, host=None, phase=None, detail=None) -> str` (`telemetry.py:46`); `analyze_run(events: list[dict]) -> dict` (`cost_report.py:11`).
- Produces: three event types — `budget_alloc {host, value, share, reason}`, `budget_reclaim {from_host, amount, redistributed_to}`, `host_abandoned {host, reason, probe_status, unused_budget}` (the last one already emitted in Task 3) — plus a `"budget"` key in `analyze_run`'s result: `{"alloc": {host: share}, "reclaimed": int, "abandoned": [{host, reason}]}`.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_budget_telemetry.py`:

```python
import json

from amaterasu.agent import cost_report
from amaterasu.agent import orchestrator as O
from amaterasu.agent.provider import FakeProvider


def _events(tmp_path):
    return [json.loads(l) for l in
            (tmp_path / "t.com" / "events.jsonl").read_text().splitlines() if l.strip()]


def test_budget_alloc_is_emitted_per_host(tmp_path):
    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\nb.t.com\n" if tool == "subfinder" else ""
        return _R()

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
          phases=["hunt"], max_hunts=10,
          reachability_send_fn=lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""})

    allocs = [e for e in _events(tmp_path) if e["type"] == "budget_alloc"]
    assert {e["detail"]["host"] for e in allocs} == {"a.t.com", "b.t.com"}
    for e in allocs:
        assert e["detail"]["share"] >= 1
        assert "value" in e["detail"] and "reason" in e["detail"]


def test_budget_reclaim_is_emitted_when_quota_is_returned(tmp_path):
    def runner_fn(tool, target):
        class _R:
            stdout = "dead.t.com\nlive.t.com\n" if tool == "subfinder" else ""
        return _R()

    def send(method, url, headers, body):
        if "dead.t.com" in url:
            raise TimeoutError("connect timeout")
        return {"status": 200, "headers": {}, "body": ""}

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
          phases=["hunt"], max_hunts=10, reachability_send_fn=send)

    evs = _events(tmp_path)
    assert [e for e in evs if e["type"] == "budget_reclaim"]
    abandoned = [e for e in evs if e["type"] == "host_abandoned"]
    assert abandoned and abandoned[0]["detail"]["host"] == "dead.t.com"


def test_cost_report_summarizes_budget():
    events = [
        {"type": "budget_alloc", "detail": {"host": "a", "value": 5.0, "share": 4,
                                            "reason": "proportional"}},
        {"type": "budget_alloc", "detail": {"host": "b", "value": 2.0, "share": 2,
                                            "reason": "proportional"}},
        {"type": "budget_reclaim", "detail": {"from_host": "a", "amount": 3,
                                              "redistributed_to": ["b"]}},
        {"type": "host_abandoned", "detail": {"host": "a", "reason": "unreachable",
                                              "probe_status": "TimeoutError",
                                              "unused_budget": 3}},
    ]
    out = cost_report.analyze_run(events)
    assert out["budget"]["alloc"] == {"a": 4, "b": 2}
    assert out["budget"]["reclaimed"] == 3
    assert out["budget"]["abandoned"] == [{"host": "a", "reason": "unreachable"}]


def test_cost_report_budget_key_present_when_no_budget_events():
    out = cost_report.analyze_run([{"type": "llm_call", "detail": {"cost_usd": 1.0}}])
    assert out["budget"] == {"alloc": {}, "reclaimed": 0, "abandoned": []}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_budget_telemetry.py -v`
Expected: FAIL — no `budget_alloc` events exist and `analyze_run` has no `"budget"` key.

- [ ] **Step 3: Emit `budget_alloc` after allocation**

In `agent/orchestrator.py`, immediately after the `_alloc = host_budget_mod.allocate(...)` line from Task 2:

```python
    for _h, _share in _alloc.items():
        elog.emit("budget_alloc", host=_h, phase="hunt",
                  detail={"host": _h, "value": round(_host_score(_h), 3),
                          "share": _share, "reason": "proportional"})
```

- [ ] **Step 4: Emit `budget_reclaim` at both reclaim sites**

All three reclaim sites must report: the end-of-host reclaim (Task 2, Step 5), the abandonment reclaim (Task 3, Step 5) and the streak demotion (Task 3, Step 5b). Define a helper immediately after the `budget_alloc` loop:

```python
    def _reclaim_budget(alloc, host, unused, tail):
        """Return `unused` quota from `host` to the hosts still ahead, and record it.
        One helper so both reclaim sites (host finished early, host abandoned)
        report identically."""
        rest = [s["host"] for s in tail]
        out = host_budget_mod.reclaim(alloc, host, unused, remaining=rest,
                                      value_fn=_host_score)
        elog.emit("budget_reclaim", host=host, phase="hunt",
                  detail={"from_host": host, "amount": unused,
                          "redistributed_to": rest})
        return out
```

Then replace both call sites with it:

```python
        # end of host body (Task 2, Step 5)
        _unused = max(0, _host_quota - (hunts - _host_spent_start))
        if _unused:
            _alloc = _reclaim_budget(_alloc, sub["host"], _unused, remaining[_hi:])
```

```python
        # abandonment (Task 3, Step 5)
        if not _probe["reachable"]:
            elog.emit("host_abandoned", host=sub["host"], phase="hunt",
                      detail={"reason": "unreachable",
                              "probe_status": _probe["status"],
                              "unused_budget": _host_quota})
            _alloc = _reclaim_budget(_alloc, sub["host"], _host_quota, remaining[_hi:])
            continue
```

```python
        # streak demotion (Task 3, Step 5b)
                if _demote:
                    _host_quota -= _demote
                    _alloc = _reclaim_budget(_alloc, sub["host"], _demote, remaining[_hi:])
```

- [ ] **Step 5: Aggregate the new events in `cost_report.py`**

In `analyze_run`, add the accumulators next to the existing ones (after `llm_calls: list[dict] = []`):

```python
    budget_alloc: dict[str, int] = {}
    budget_reclaimed = 0
    abandoned: list[dict] = []
```

Add these branches to the event loop, after the `elif t == "phase_change":` branch:

```python
        elif t == "budget_alloc":
            budget_alloc[d.get("host", "—")] = d.get("share") or 0
        elif t == "budget_reclaim":
            budget_reclaimed += d.get("amount") or 0
        elif t == "host_abandoned":
            abandoned.append({"host": d.get("host", "—"),
                              "reason": d.get("reason", "—")})
```

And add to the returned dict:

```python
        "budget": {"alloc": dict(budget_alloc), "reclaimed": budget_reclaimed,
                   "abandoned": abandoned},
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_budget_telemetry.py -v`
Expected: PASS, 4 tests.

- [ ] **Step 7: Run the full cross-package suite**

Run: `python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`
Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add agent/orchestrator.py agent/cost_report.py agent/tests/test_budget_telemetry.py
git commit -m "feat(agent): budget allocation telemetry

budget_alloc records each host's value and quota, budget_reclaim records quota
returned by a host that finished early or was abandoned, and cost_report
summarizes both alongside the abandoned hosts. An allocation that starves a
product host is now visible in events.jsonl instead of only in the hunt-event
histogram after the fact.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

## Verification (after all tasks)

- [ ] Full suite green: `python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`
- [ ] Offline pipeline still wires end to end: `python3 -m amaterasu.agent.orchestrator example.com --scope <a scope dir> --mock` from the PARENT directory, then confirm `events.jsonl` contains `budget_alloc` for every host.
- [ ] Read the run's own summary: `python3 -m amaterasu.agent.cost_report targets/example.com/events.jsonl` and confirm the budget block prints.

## Spec coverage

| Spec section | Task |
|---|---|
| `host_value` / `allocate` / `reclaim` | 1 |
| Config constants + weights | 1 |
| D1 per-host quota, D2 ordering by value | 2 |
| D3 reachability probe, abandonment, reclaim | 3 |
| D4 anon-nav pre-pass before allocation | 4 |
| `budget_alloc` / `budget_reclaim` / `host_abandoned` + `cost_report` readout | 5 |
| privy regression fixture | 1 (Step 1, `test_privy_regression_product_hosts_get_budget`) |
| `UNREACHABLE_SURFACE_CAP` stays telemetry-only for the hard cut; a tripped streak demotes the host | 3 (Step 5b) — the constant and the streak counter are unchanged; only a quota demotion is added beside the existing event |
| Single-host run keeps its whole budget | 1 (`test_single_host_gets_the_whole_budget`) |
