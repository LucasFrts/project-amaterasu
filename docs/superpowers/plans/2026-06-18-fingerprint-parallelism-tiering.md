# Fingerprint Parallelism + Core/Internal Tiering Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Parallelize the orchestrator's fingerprint phase (configurable worker pool) and
tag every discovered host as `core` (explicit/primary-target asset) or `internal`
(other wildcard-zone corp infra), defaulting the pipeline to `core` only so a plain run
maps the bounty-eligible surface fast and skips low-value internal infra until asked for.

**Architecture:** `agent/recon.py` tags tier at discovery time; `agent/blackboard.py`
persists it and gets a write lock for concurrent saves; `agent/orchestrator.py` runs
fingerprint with a `ThreadPoolExecutor`, filters by `--tier`, skips already-fingerprinted
hosts, and gates `triage` on "has a fingerprint" so the tier filter cascades through
rank/hunt without a flag on every phase.

**Tech Stack:** Python 3, `concurrent.futures.ThreadPoolExecutor`, `threading.Lock`,
pytest (existing test suite, `amaterasu.agent.tests`).

## Global Constraints

- Repo is the `amaterasu` package; run every command from its **parent** directory
  (`/home/lucas/projects/bug-bounty`), e.g.
  `cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests -v`.
- Don't break existing tests in `agent/tests/test_analyst_recon.py`,
  `agent/tests/test_blackboard.py`, `agent/tests/test_orchestrator_phases.py`,
  `agent/tests/test_orchestrator.py` — these encode current behavior other tasks rely on.
- `recon.discover()`'s tier rule (don't get this backwards): `apexes` always includes
  `apex_host` itself (see `_enum_plan`), so a host found by enumerating `apex_host` is
  `"core"` — only hosts found by enumerating an *other* wildcard-zone apex (e.g.
  `*.sc-core.net`) are `"internal"`.
- Default behavior change is intentional: a plain run today fingerprints/triages/hunts
  every in-scope host; after this plan, a plain run only touches `tier == "core"` hosts.
  This is the point of the feature — confirm new tests assert the new default, not the
  old one.

---

### Task 1: Tag discovery tier in `agent/recon.py`

**Files:**
- Modify: `agent/recon.py` (whole file — it's 67 lines)
- Test: `agent/tests/test_analyst_recon.py`

**Interfaces:**
- Produces: `discover(apex_host, gate, *, runner_fn, log=None) -> list[tuple[str, str]]`
  — each tuple is `(host, tier)` where `tier` is the literal string `"core"` or
  `"internal"`. This is what Task 3 consumes.

- [ ] **Step 1: Write the failing tests**

Replace the existing `test_discover_scope_filters_subdomains` test (it currently asserts
a flat list of strings; the function now returns tuples) and add one new test for the
internal tier, in `agent/tests/test_analyst_recon.py`:

```python
def test_discover_scope_filters_subdomains():
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        assert tool == "subfinder"
        return _Res("api.t.com\nblog.t.com\nevil.com\n")
    g = ScopeGate(["*.t.com"], ["blog.t.com"])
    subs = discover("t.com", g, runner_fn=fake_runner)
    hosts = [h for h, _ in subs]
    assert "api.t.com" in hosts
    assert "blog.t.com" not in hosts       # excluded
    assert "evil.com" not in hosts         # out of scope
    assert dict(subs)["api.t.com"] == "core"   # enumerating apex_host itself -> core


def test_discover_tags_other_wildcard_zones_internal():
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        # apex_host ("t.com") enumeration -> empty; the *other* wildcard zone
        # ("zone.net") enumeration -> one host
        if target == "t.com":
            return _Res("")
        if target == "zone.net":
            return _Res("box.zone.net\n")
        return _Res("")
    g = ScopeGate(["*.zone.net"], [])
    subs = discover("t.com", g, runner_fn=fake_runner)
    by_host = dict(subs)
    assert by_host["box.zone.net"] == "internal"


def test_discover_explicit_hosts_are_core():
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        return _Res("")    # no enumeration results — explicit host is seeded directly
    g = ScopeGate(["explicit.t.com"], [])
    subs = discover("t.com", g, runner_fn=fake_runner)
    assert dict(subs)["explicit.t.com"] == "core"
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_analyst_recon.py -v
```
Expected: `test_discover_scope_filters_subdomains` FAILS (unpacking error — function still
returns plain strings, not tuples); the two new tests FAIL with `NameError`/import or
assertion errors since the tier behavior doesn't exist yet.

- [ ] **Step 3: Implement tiered discovery**

Replace the full contents of `agent/recon.py`:

```python
"""Recon: subdomain discovery for fixed-list + wildcard-zone programs, scope-filtered.

Handles three scope shapes in one pass:
  - explicit hosts ("app.snapchat.com")          -> seeded directly (known assets), tier=core
  - wildcard zones ("*.sc-core.net")             -> apex enumerated, subs strict-filtered, tier=internal
  - the apex passed on the CLI                    -> enumerated, tier=core (it's the primary target)

(JS-mining / URL discovery is an A4b hook layered on top of these hosts.)
"""
from __future__ import annotations


def _enum_plan(apex_host: str, in_patterns: list[str]) -> tuple[list[str], list[str]]:
    """Return (explicit_hosts, enum_apexes) derived from the scope patterns."""
    explicit, apexes = [], {apex_host}
    for pat in in_patterns:
        p = pat.strip().lower()
        if not p or "/" in p:                       # skip paths / source-code entries
            continue
        if p.startswith("*."):
            apexes.add(p[2:])                        # enumerate the wildcard zone apex
        elif "*" not in p:
            explicit.append(p)                       # a concrete in-scope host
    return explicit, sorted(apexes)


def discover(apex_host: str, gate, *, runner_fn, log=None) -> list[tuple[str, str]]:
    """runner_fn(tool, target) -> object with .stdout. Returns [(host, tier), ...].

    tier is "core" for explicit scope-file hosts and for hosts found by enumerating
    apex_host itself; "internal" for hosts found by enumerating any other wildcard
    zone (e.g. *.sc-core.net corp infra). The runner is expected to permit the
    wildcard-zone apexes as enumeration targets; every discovered host is still
    gated by `gate` (strict hunt scope) before being returned, so a zone apex never
    leaks into the hunt surface.
    """
    say = log or (lambda *_: None)
    in_patterns = list(getattr(gate, "in_patterns", []) or [])
    explicit, enum_apexes = _enum_plan(apex_host, in_patterns)

    out, seen = [], set()
    def add(host: str, tier: str) -> None:
        h = host.strip().lower()
        if h and h not in seen and gate.allows("https://" + h):
            seen.add(h)
            out.append((h, tier))

    # 1. seed explicit in-scope hosts (known assets — no enumeration needed)
    for h in explicit:
        add(h, "core")
    say(f"recon: seeded {len(out)} explicit in-scope host(s)")

    # 2. enumerate the apex + each wildcard zone
    for ap in enum_apexes:
        tier = "core" if ap == apex_host else "internal"
        res = runner_fn("subfinder", ap)
        ran = getattr(res, "ran", True)
        stdout = getattr(res, "stdout", "") or ""
        if not ran:
            say(f"recon: subfinder {ap}: SKIPPED ({getattr(res, 'stderr', '')[:80]})")
            continue
        before = len(out)
        for line in stdout.splitlines():
            add(line, tier)
        say(f"recon: subfinder {ap}: +{len(out) - before} in-scope host(s) (tier={tier})")

    if not out:
        say("recon: WARNING — 0 in-scope hosts discovered. Check scope patterns, "
            "tool availability (arsenal container), and network egress.")
    return out
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_analyst_recon.py -v
```
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/agent/recon.py amaterasu/agent/tests/test_analyst_recon.py
git commit -m "feat(amaterasu): tag recon discovery with core/internal tier"
```

---

### Task 2: Persist tier + thread-safe `Apex.save()` in `agent/blackboard.py`

**Files:**
- Modify: `agent/blackboard.py`
- Test: `agent/tests/test_blackboard.py`

**Interfaces:**
- Consumes: nothing new from Task 1 (this task is independent of recon's return type;
  it just needs to accept and store a `tier` string).
- Produces: `Apex.add_subdomain(self, host: str, live: bool, tech: list[str], tier: str = "core") -> None`
  persists `{"host", "live", "tech", "status", "tier"}` per subdomain. `Apex.save()` is
  now safe to call from multiple threads concurrently. Task 3 relies on both.

- [ ] **Step 1: Write the failing tests**

Add to `agent/tests/test_blackboard.py`:

```python
def test_add_subdomain_persists_tier(tmp_path):
    a = Apex(tmp_path / "t")
    a.add_subdomain("internal.zone.net", live=True, tech=[], tier="internal")
    a.add_subdomain("core.t.com", live=True, tech=[])     # default tier
    by_host = {s["host"]: s["tier"] for s in a.state["subdomains"]}
    assert by_host["internal.zone.net"] == "internal"
    assert by_host["core.t.com"] == "core"


def test_apex_save_is_thread_safe(tmp_path):
    import json
    import threading
    a = Apex(tmp_path / "t")
    for i in range(20):
        a.add_subdomain(f"h{i}.t.com", live=True, tech=[])

    def worker(i):
        sub = next(s for s in a.state["subdomains"] if s["host"] == f"h{i}.t.com")
        sub["tech"] = [f"tech{i}"]
        a.save()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # file must still be valid JSON containing every thread's update
    on_disk = json.loads(a.path.read_text())
    by_host = {s["host"]: s["tech"] for s in on_disk["subdomains"]}
    for i in range(20):
        assert by_host[f"h{i}.t.com"] == [f"tech{i}"]
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_blackboard.py -v
```
Expected: `test_add_subdomain_persists_tier` FAILS with `KeyError: 'tier'`.
`test_apex_save_is_thread_safe` likely PASSES already (small N, low collision chance) or
flakily fails — either way it's not yet a guaranteed-safe contract until Step 3 adds the
lock; keep it as a regression guard going forward.

- [ ] **Step 3: Implement tier persistence + save lock**

In `agent/blackboard.py`, add `import threading` to the top imports, then modify the
`Apex` class:

```python
class Apex:
    def __init__(self, target_dir: Path):
        self.dir = Path(target_dir)
        self.path = self.dir / "state.json"
        self._lock = threading.Lock()
        if self.path.exists():
            self.state = json.loads(self.path.read_text())
        else:
            self.state = {"name": self.dir.name, "phase": "init", "created": _now(),
                          "scope": {"in": [], "out": []},
                          "subdomains": [], "intel": [], "confirmed": []}
            self.save()

    def save(self) -> None:
        with self._lock:
            _save_atomic(self.path, self.state)

    def set_phase(self, phase: str) -> None:
        self.state["phase"] = phase
        self.save()

    def add_subdomain(self, host: str, live: bool, tech: list[str], tier: str = "core") -> None:
        if any(s["host"] == host for s in self.state["subdomains"]):
            return
        self.state["subdomains"].append(
            {"host": host, "live": live, "tech": tech, "status": "new", "tier": tier})
        self.save()
```

(Only `__init__`, `save`, `set_phase` shown for the lock addition context — `set_phase`
is unchanged, included so the diff is unambiguous about where `add_subdomain` sits
relative to it. Leave every other method in the file as-is.)

- [ ] **Step 4: Run tests to verify they pass**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_blackboard.py -v
```
Expected: all PASS, including the full existing suite in that file (tier defaults to
`"core"` so none of the pre-existing `add_subdomain(...)` calls without a `tier` kwarg
break).

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/agent/blackboard.py amaterasu/agent/tests/test_blackboard.py
git commit -m "feat(amaterasu): persist subdomain tier + lock Apex.save() for concurrent writers"
```

---

### Task 3: Parallel, tier-filtered, skip-if-done fingerprint phase + CLI flags

**Files:**
- Modify: `agent/orchestrator.py`
- Test: `agent/tests/test_orchestrator_phases.py`

**Interfaces:**
- Consumes: `recon_mod.discover(...) -> list[tuple[str, str]]` (Task 1),
  `apex.add_subdomain(host, live, tech, tier=...)` (Task 2), `Apex.save()` now
  lock-protected (Task 2).
- Produces: `run(..., tier: str = "core", fingerprint_workers: int = 8, ...) -> Apex`
  — two new keyword-only-by-convention params (positional callers in this codebase
  always use keywords for `run`, per the existing test suite). CLI gains `--tier` and
  `--fingerprint-workers`. Task 5 reads `apex.state["subdomains"]` (host/tier/fingerprint
  presence) to compute the pending-tier notice — no new interface needed there beyond
  what Task 2 already persists.

- [ ] **Step 1: Write the failing tests**

Add to `agent/tests/test_orchestrator_phases.py`:

```python
def test_recon_persists_tier_per_subdomain(tmp_path):
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon"])
    sub = next(s for s in apex.state["subdomains"] if s["host"] == "api.t.com")
    assert sub["tier"] == "core"      # enumerating apex_host itself


def test_fingerprint_default_tier_skips_internal(tmp_path):
    import json
    def runner_fn(tool, target):
        if tool == "subfinder" and target == "t.com":
            return _Res("api.t.com\n")
        if tool == "subfinder" and target == "zone.net":
            return _Res("box.zone.net\n")
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com", "*.zone.net"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"])      # default tier="core"
    core = apex.subdomain("api.t.com")
    internal = apex.subdomain("box.zone.net")
    assert core.state["fingerprint"]                  # core host fingerprinted
    assert internal.state["fingerprint"] == {}         # internal host skipped by default


def test_fingerprint_tier_all_processes_both(tmp_path):
    import json
    def runner_fn(tool, target):
        if tool == "subfinder" and target == "t.com":
            return _Res("api.t.com\n")
        if tool == "subfinder" and target == "zone.net":
            return _Res("box.zone.net\n")
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com", "*.zone.net"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"], tier="all")
    assert apex.subdomain("api.t.com").state["fingerprint"]
    assert apex.subdomain("box.zone.net").state["fingerprint"]


def test_fingerprint_skips_already_done_hosts(tmp_path):
    import json
    calls = []
    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\n")
        if tool == "httpx-fp":
            calls.append(target)
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    provider = FakeProvider([])
    base = tmp_path
    # first run fingerprints api.t.com
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=base, provider=provider,
        runner_fn=runner_fn, query_fn=lambda t: [], phases=["recon", "fingerprint"])
    assert len(calls) == 1
    # second run on the same state dir must not re-fingerprint it
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=base, provider=provider,
        runner_fn=runner_fn, query_fn=lambda t: [], phases=["recon", "fingerprint"])
    assert len(calls) == 1     # still 1 — skipped on the second pass


def test_fingerprint_workers_param_accepted(tmp_path):
    import json
    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\n")
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"], fingerprint_workers=2)
    assert apex.subdomain("api.t.com").state["fingerprint"]
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py -v
```
Expected: the five new tests FAIL — `run()` doesn't accept `tier`/`fingerprint_workers`
kwargs yet (`TypeError: run() got an unexpected keyword argument`), and recon doesn't
persist `tier`.

- [ ] **Step 3: Update the recon block + fingerprint phase + CLI in `agent/orchestrator.py`**

Add the import at the top (with the other stdlib imports):

```python
from concurrent.futures import ThreadPoolExecutor
```

Change the `run()` signature (currently `def run(apex_host: str, *, in_scope: ..., ...)`):

```python
def run(apex_host: str, *, in_scope: list[str], out_scope: list[str] | None = None,
        base: Path = TARGETS_DIR, provider, runner_fn, query_fn,
        seed_surface: list[dict] | None = None, model: str | None = None,
        max_hunts: int = MAX_HUNTS, phases: list[str] | None = None,
        tier: str = "core", fingerprint_workers: int = 8) -> Apex:
```

Replace the recon block:

```python
    # recon: discover in-scope subdomains
    if "recon" in phases:
        hosts = recon_mod.discover(apex_host, gate, runner_fn=runner_fn, log=print)
        for host, host_tier in hosts:
            apex.add_subdomain(host, live=True, tech=[], tier=host_tier)
        if not hosts:
            print("orchestrator: recon found 0 in-scope hosts — nothing to rank or "
                  "hunt. (scope patterns? arsenal container down? no egress?)")
```

Replace the fingerprint block:

```python
    # fingerprint: deterministic tech (server + client + JS) per live host, parallel,
    # tier-filtered, skip hosts already fingerprinted (cheap, idempotent re-runs)
    if "fingerprint" in phases:
        apex.set_phase("fingerprint")
        wanted_tiers = {"core", "internal"} if tier == "all" else {tier}
        targets = [s["host"] for s in apex.state["subdomains"]
                   if s.get("tier", "core") in wanted_tiers
                   and not apex.subdomain(s["host"]).state.get("fingerprint")]

        def _job(host: str):
            return host, fingerprint_mod.collect(host, runner_fn=runner_fn,
                                                 in_scope_fn=gate.allows)

        if targets:
            with ThreadPoolExecutor(max_workers=fingerprint_workers) as ex:
                for host, fp in ex.map(_job, targets):
                    sd = apex.subdomain(host)
                    sd.set_fingerprint(fp)
                    tech = fingerprint_mod.flat_tech(fp)
                    sub = next(s for s in apex.state["subdomains"] if s["host"] == host)
                    sub["tech"] = tech
                    apex.save()
                    print(f"fingerprint {host}: tech={tech} "
                          f"cve={fp['server']['cve']} js={len(fp['js']['endpoints'])}")
```

Update the `--out-dir` argparse block in `main()` to add the two new flags right after it:

```python
    p.add_argument("--out-dir", default=None,
                   help="parent dir for engagement state (default: targets/). "
                        "Nest under a program folder, e.g. --out-dir targets/snapchat "
                        "writes targets/snapchat/<apex>/.")
    p.add_argument("--tier", default="core", choices=["core", "internal", "all"],
                   help="which scope tier the fingerprint phase processes this run "
                        "(default: core — explicit/primary-target assets). Internal "
                        "infra (other wildcard-zone hosts) is skipped by default; "
                        "re-run with --tier internal (or all) to map the rest.")
    p.add_argument("--fingerprint-workers", type=int, default=8,
                   help="max concurrent hosts during the fingerprint phase (default: 8)")
```

Update the `run(...)` call site in `main()` to pass both through:

```python
    out_base = Path(args.out_dir) if args.out_dir else TARGETS_DIR
    apex = run(args.apex, in_scope=in_scope, base=out_base, provider=provider,
               runner_fn=runner_fn, query_fn=query_fn, max_hunts=args.max_hunts,
               model=args.model, phases=phases, tier=args.tier,
               fingerprint_workers=args.fingerprint_workers)
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py -v
```
Expected: all PASS, including the full pre-existing suite in that file (default
`tier="core"` plus the apex-host-enumeration-is-core rule from Task 1 means every
existing test, which only ever uses `in_scope=["*.t.com"]` with `apex_host="t.com"`,
keeps fingerprinting its single discovered host exactly as before).

- [ ] **Step 5: Run the full agent test suite to catch any other regressions**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests -v
```
Expected: all PASS.

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py
git commit -m "feat(amaterasu): parallel + tier-filtered + skip-done fingerprint phase, --tier/--fingerprint-workers flags"
```

---

### Task 4: Triage skips hosts with no fingerprint signal

**Files:**
- Modify: `agent/orchestrator.py`
- Test: `agent/tests/test_orchestrator_phases.py`

**Interfaces:**
- Consumes: `sd.state.get("fingerprint")` (already produced by Task 3 — empty dict `{}`
  for an unfingerprinted host since `Subdomain.__init__` defaults `"fingerprint": {}`).
- Produces: no new interface — this is a behavior-only change so rank/hunt naturally
  exclude internal-tier hosts when `tier="core"` (the default) skipped fingerprinting
  them. No other task depends on this beyond "triage doesn't call `run_triage` for
  fingerprint-less hosts."

- [ ] **Step 1: Write the failing test**

Add to `agent/tests/test_orchestrator_phases.py`:

```python
def test_triage_skips_hosts_with_no_fingerprint(tmp_path):
    import json
    def runner_fn(tool, target):
        if tool == "subfinder" and target == "t.com":
            return _Res("api.t.com\n")
        if tool == "subfinder" and target == "zone.net":
            return _Res("box.zone.net\n")
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    # FakeProvider.complete() returns a safe '{}' default once its canned-response
    # queue is exhausted (see agent/provider.py) rather than raising, so an empty
    # `suspected` list for box.zone.net would hold true either way — the real
    # discriminator is the call count: only api.t.com (core, fingerprinted) must
    # reach run_triage at all.
    provider = FakeProvider(
        ['t ```json\n[{"vuln_class":"ssrf","signal":"s","confidence":0.9,"evidence":"e"}]\n```'])
    apex = run("t.com", in_scope=["*.t.com", "*.zone.net"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "triage"])
    assert apex.subdomain("api.t.com").state["suspected"]
    triage_calls = [c for c in provider.calls if "# ROLE: triage" in c]
    assert len(triage_calls) == 1     # box.zone.net (internal, no fingerprint) skipped
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py::test_triage_skips_hosts_with_no_fingerprint -v
```
Expected: FAILS — `box.zone.net` currently gets triaged too (with an empty fingerprint,
producing weak/no suspected classes from deterministic rules, but `run_triage` is still
called, consuming a second provider reply or hitting the exhausted-queue path).

- [ ] **Step 3: Implement the guard**

In `agent/orchestrator.py`, change the triage loop:

```python
    if "triage" in phases:
        apex.set_phase("triage")
        for sub in apex.state["subdomains"]:
            sd = apex.subdomain(sub["host"])
            if not sd.state.get("fingerprint"):
                continue   # no signal yet — host not fingerprinted this run (tier filter)
            suspected = triage_mod.run_triage(sub["host"], sd.state.get("fingerprint", {}),
                                              in_scope=in_scope, provider=provider,
                                              model=pick("triage"))
            sd.set_suspected(suspected)
            print(f"triage {sub['host']}: suspected="
                  f"{[(s['vuln_class'], s['confidence']) for s in suspected]}")
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py -v
```
Expected: all PASS.

- [ ] **Step 5: Run the full agent test suite**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests -v
```
Expected: all PASS.

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py
git commit -m "feat(amaterasu): triage skips hosts with no fingerprint signal, cascading the tier filter"
```

---

### Task 5: End-of-run pending-internal-tier notice

**Files:**
- Modify: `agent/orchestrator.py`
- Test: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `apex.state["subdomains"]` entries' `tier` (Task 2) and
  `apex.subdomain(host).state.get("fingerprint")` (Task 3's skip-if-done check uses the
  same read).
- Produces: nothing new for other tasks — this is the final, user-facing piece.

- [ ] **Step 1: Write the failing test**

`agent/tests/test_orchestrator.py` currently has no `main()`/CLI tests, only `run()`
tests (confirmed by reading the file — it imports `run` and `FakeProvider` only). Add a
standalone test of the new pure helper function (no CLI/capsys plumbing needed):

```python
def test_pending_internal_notice_reports_unmapped_hosts(tmp_path):
    from amaterasu.agent.orchestrator import _pending_internal_notice
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    apex.add_subdomain("box.zone.net", live=True, tech=[], tier="internal")
    # box.zone.net has no fingerprint set -> still pending
    msg = _pending_internal_notice(apex)
    assert "1 internal-tier host" in msg
    assert "--tier internal" in msg


def test_pending_internal_notice_empty_when_none_pending(tmp_path):
    from amaterasu.agent.orchestrator import _pending_internal_notice
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    assert _pending_internal_notice(apex) == ""


def test_pending_internal_notice_pluralizes_correctly(tmp_path):
    from amaterasu.agent.orchestrator import _pending_internal_notice
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("a.zone.net", live=True, tech=[], tier="internal")
    apex.add_subdomain("b.zone.net", live=True, tech=[], tier="internal")
    assert "2 internal-tier hosts" in _pending_internal_notice(apex)
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -v
```
Expected: FAIL with `ImportError: cannot import name '_pending_internal_notice'`.

- [ ] **Step 3: Implement `_pending_internal_notice` and call it from `main()`**

In `agent/orchestrator.py`, add this function near `_read_scope` (private helpers live
together at the bottom of the file):

```python
def _pending_internal_notice(apex: Apex) -> str:
    """Return a notice string if internal-tier hosts remain unfingerprinted, else ''."""
    pending = sum(1 for s in apex.state["subdomains"]
                  if s.get("tier") == "internal"
                  and not apex.subdomain(s["host"]).state.get("fingerprint"))
    if not pending:
        return ""
    plural = "s" if pending != 1 else ""
    return (f"{pending} internal-tier host{plural} not yet mapped. "
            f"Re-run with --tier internal (or --tier all) to finish the sweep.")
```

In `main()`, right after the existing summary print:

```python
    print(f"phase={apex.state['phase']} confirmed={len(apex.state['confirmed'])} "
          f"-> {apex.dir}")
    notice = _pending_internal_notice(apex)
    if notice:
        print(notice)
    return 0
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -v
```
Expected: all PASS.

- [ ] **Step 5: Run the full agent test suite one last time**

```bash
cd /home/lucas/projects/bug-bounty && python3 -m pytest amaterasu/agent/tests -v
```
Expected: all PASS, zero regressions across the whole `agent` package.

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator.py
git commit -m "feat(amaterasu): print pending-internal-tier notice at end of run"
```

---

## Manual verification (after Task 5)

Confirm the new default behavior end-to-end against the already-scaffolded Snapchat
target (scope file already has explicit core hosts + `*.sc-core.net`/`*.sc-corp.net`
wildcard zones — exactly the shape this feature targets):

```bash
cd /home/lucas/projects/bug-bounty
BURP_MCP_JAR="/home/lucas/.BurpSuite/bapps/9952290f04ed4f628e624d0aa9dccebc/burp-mcp-all.jar" \
BURP_MCP_URL="http://localhost:9876" \
python3 -m amaterasu.agent.orchestrator snapchat.com \
    --scope amaterasu/targets/snapchat/program.txt \
    --out-dir amaterasu/targets/snapchat \
    --phases recon,fingerprint
```

Expected: only the ~32 explicit `core`-tier hosts get fingerprinted (check
`targets/snapchat/snapchat.com/state.json` — every `core` subdomain has a non-empty
`tech` array; every `internal` one still has `tech: []`), and it finishes in minutes
instead of hours given 8-way parallelism. Then confirm the pending notice prints the
correct internal count and the exact `--tier internal` re-run command works.
