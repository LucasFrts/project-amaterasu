# Parallel Recon-Stage Dispatch (Part 4 Plan B) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Absorb the wall-clock cost of slow recon tools (`shuffledns`/`gobuster`/`dirsearch` brute-forcing, in particular) by running each stage's tool dispatch concurrently, reusing the existing `agent/wave.py:run_wave` executor — the exact mechanism `HUNT_WAVE_WIDTH` already uses for parallel hunt waves — instead of adding a new concurrency primitive. This is Part 4 Plan B, building on Plan A's two dispatch functions (`dispatch_host_enum_stages`, `dispatch_content_discovery_stages`, both already merged and currently serial — one `runner_fn` call at a time per stage).

**Architecture:** One shared helper, `_dispatch_targets`, added to `agent/recon_dispatch.py`, wraps `wave_mod.run_wave` for a list of `(stage, dispatch_target)` pairs — this is the one new piece of concurrency-facing code, reused by both dispatch functions rather than duplicated. Each existing dispatch function is split into two phases it already effectively has: (1) a serial, cheap filtering pass (tool-category check, target validity + scope gate — unchanged, still fail-closed, still runs before ANY tool executes) that builds the list of `(stage, target)` pairs to actually run, and (2) the tool-running pass, which now goes through `_dispatch_targets` instead of a plain `for` loop, so multiple stages' tool calls overlap in wall-clock time. Result-parsing (turning stdout into hosts or surface dicts) stays exactly as it is today, just fed from `run_wave`'s order-aligned output instead of a synchronous loop.

**Tech Stack:** Python 3.10, pytest, `concurrent.futures` (via the existing `agent/wave.py`, not touched directly).

## Global Constraints

- Reuse `agent.wave.run_wave` exactly as-is — do not modify `agent/wave.py` or duplicate its executor/timeout logic. It already guarantees: results aligned to input order regardless of completion order, a raising worker yields `None` for its slot without aborting the wave, and `width<=1` runs inline (the "byte-equivalent sequential anchor", per its own docstring) — this last property is what keeps every existing Plan A test passing unmodified if a test forces `width=1`.
- New config constants: `RECON_DISPATCH_WAVE_WIDTH` and `RECON_DISPATCH_WAVE_WALL_S`, added to `agent/config.py` following the exact style/placement precedent of `HUNT_WAVE_WIDTH`/`HUNT_WAVE_WALL_S` (comment explaining the concurrency rationale and citing the byte-equivalence anchor for `width<=1`).
- The fail-closed target scope-gate check (the theory's `host` is LLM-chosen, validated + gated via `_valid_host`/`gate.allows` before any tool runs) MUST stay in the serial filtering phase, before `_dispatch_targets` is ever called — parallelizing dispatch must NEVER parallelize (or skip) that gate. This is the same security property Part 3B-ii's and Part 4 Plan A's final reviews both required; do not regress it while refactoring for concurrency.
- Do not change either dispatch function's public signature or return shape — `dispatch_host_enum_stages` still returns `list[tuple[str, str]]`, `dispatch_content_discovery_stages` still returns `list[dict]` in the same shape as before. Every existing test in `agent/tests/test_recon_dispatch.py` must keep passing unmodified (add new tests, don't rewrite old ones to accommodate the refactor).
- This plan does NOT touch `agent/orchestrator.py` — the two dispatch functions' call sites are unchanged; only their internals become concurrent. No new phase-machine wiring.

---

### Task 1: `RECON_DISPATCH_WAVE_WIDTH` + `RECON_DISPATCH_WAVE_WALL_S` config constants

**Files:**
- Modify: `agent/config.py` (append near `HUNT_WAVE_WIDTH`/`HUNT_WAVE_WALL_S`, same section style)
- Test: `agent/tests/test_config.py`

**Interfaces:**
- Produces: `RECON_DISPATCH_WAVE_WIDTH: int` and `RECON_DISPATCH_WAVE_WALL_S: float`, both importable from `amaterasu.agent.config`.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_config.py`:

```python
def test_recon_dispatch_wave_width_and_wall_are_sane():
    from amaterasu.agent import config
    assert config.RECON_DISPATCH_WAVE_WIDTH >= 1
    assert config.RECON_DISPATCH_WAVE_WALL_S > 0
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 -m pytest agent/tests/test_config.py -k recon_dispatch_wave -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.config' has no attribute 'RECON_DISPATCH_WAVE_WIDTH'`

- [ ] **Step 3: Add the constants to `agent/config.py`**

Find the `HUNT_WAVE_WIDTH = 2` / `HUNT_WAVE_CAP = 12` / `HUNT_WAVE_WALL_S = ...` block (search `grep -n "HUNT_WAVE_W" agent/config.py`) and add, right after `HUNT_WAVE_WALL_S`'s line:

```python
# --- Recon-dispatch wave (Part 4 Plan B) -------------------------------------
RECON_DISPATCH_WAVE_WIDTH = 3   # concurrent tool calls per dispatch pass, run_wave-backed.
                                 # width<=1 is the byte-equivalent sequential anchor (same
                                 # guarantee HUNT_WAVE_WIDTH relies on) -- keep it exercised
                                 # by an explicit monkeypatch in tests, never delete the path.
# Wall-clock cap on the TOTAL wait for one dispatch pass (run_wave). Recon tools are
# subprocess-bound (not LLM-API-bound like hunt), so this is sized for a slow
# brute-force pass (shuffledns/gobuster/dirsearch), not HUNT_TIMEOUT/DS_API_TIMEOUT.
RECON_DISPATCH_WAVE_WALL_S = 300.0   # 5 minutes
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_config.py -k recon_dispatch_wave -v`
Expected: PASS

- [ ] **Step 5: Run the full config test file**

Run: `python3 -m pytest agent/tests/test_config.py -v`
Expected: all PASS

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/tests/test_config.py
git commit -m "feat(recon): add RECON_DISPATCH_WAVE_WIDTH/WALL_S config constants

Concurrency knobs for Part 4 Plan B (parallel recon-stage dispatch),
following the same width/wall pattern already established by
HUNT_WAVE_WIDTH/HUNT_WAVE_WALL_S. width<=1 stays the byte-equivalent
sequential anchor. Not consumed yet -- that's the next task."
```

---

### Task 2: Parallelize `dispatch_host_enum_stages` via a shared `_dispatch_targets` helper

**Files:**
- Modify: `agent/recon_dispatch.py`
- Test: `agent/tests/test_recon_dispatch.py`

**Interfaces:**
- Produces: `_dispatch_targets(pairs: list[tuple[dict, str]], *, runner_fn) -> list[tuple[tuple[dict, str], object | None]]` — a private (not `_`-exported-by-convention but module-internal) helper wrapping `wave_mod.run_wave`. Each pair is `(stage_dict, dispatch_target_str)`; each result is either the tool's raw result object (with a `.stdout` attribute, matching every `runner_fn` return value already used elsewhere) or `None` if that stage's call raised or overran `RECON_DISPATCH_WAVE_WALL_S`.
- Consumes: `agent.wave.run_wave`, `agent.config.RECON_DISPATCH_WAVE_WIDTH`/`RECON_DISPATCH_WAVE_WALL_S` (Task 1).
- Modifies: `dispatch_host_enum_stages`'s internals (NOT its signature or return shape) to use this helper.

- [ ] **Step 1: Write the failing tests**

Append to `agent/tests/test_recon_dispatch.py`:

```python
def test_host_enum_dispatch_runs_multiple_stages_concurrently(monkeypatch):
    """With width>1, two stages' tool calls overlap in wall-clock time --
    proves dispatch_host_enum_stages is actually using the wave path, not
    silently staying serial."""
    import time
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 2)
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WALL_S", 5.0)

    stages = [{"tool": "amass", "host": "a.example.com", "reason": "r"},
              {"tool": "assetfinder", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        time.sleep(0.2)
        return _Res(f"{tool}.example.com\n")

    start = time.monotonic()
    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    elapsed = time.monotonic() - start

    assert elapsed < 0.35   # two 0.2s calls in parallel, not 0.4s serial
    hosts = {h for h, _ in result}
    assert hosts == {"amass.example.com", "assetfinder.example.com"}


def test_host_enum_dispatch_width1_stays_sequential_and_correct(monkeypatch):
    """width<=1 is the byte-equivalent anchor -- same results, just serial."""
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 1)

    stages = [{"tool": "amass", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res("new.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [("new.example.com", "core")]


def test_host_enum_dispatch_one_stage_error_does_not_abort_others(monkeypatch):
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 2)

    stages = [{"tool": "amass", "host": "a.example.com", "reason": "r"},
              {"tool": "assetfinder", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        if tool == "amass":
            raise RuntimeError("tool crashed")
        return _Res("ok.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [("ok.example.com", "core")]
```

These reuse `_Res`/`_AllowAll` already defined at the top of the file — don't redefine them. All 6 pre-existing `dispatch_host_enum_stages`/`HOST_ENUM_TOOLS` tests in this file (from Part 3B-ii) must keep passing unmodified after Task 2's refactor — do not edit them.

- [ ] **Step 2: Run the new tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -k "concurrently or width1_stays or error_does_not_abort_others" -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.recon_dispatch' has no attribute 'RECON_DISPATCH_WAVE_WIDTH'` (the constant isn't imported into this module's namespace yet).

- [ ] **Step 3: Add the shared helper and refactor `dispatch_host_enum_stages`**

Add these imports to the top of `agent/recon_dispatch.py` (alongside the existing ones):

```python
from amaterasu.agent import wave as wave_mod
from amaterasu.agent.config import RECON_DISPATCH_WAVE_WALL_S, RECON_DISPATCH_WAVE_WIDTH
```

Add the shared helper (place it after the two `_TOOLS` frozensets, before `dispatch_host_enum_stages`):

```python
def _dispatch_targets(pairs: list[tuple[dict, str]], *, runner_fn):
    """Run each (stage, dispatch_target) pair's tool call concurrently (Part 4
    Plan B), results aligned back to input order via wave.run_wave. A stage
    whose tool call raises or overruns the wall yields None for its slot --
    one bad/slow stage never blocks the others. width<=1 runs inline
    (wave.run_wave's own byte-equivalent sequential anchor)."""
    def _call(pair):
        stage, target = pair
        return runner_fn(stage["tool"], target)
    return wave_mod.run_wave(pairs, _call, width=RECON_DISPATCH_WAVE_WIDTH,
                             wall=RECON_DISPATCH_WAVE_WALL_S)
```

Replace `dispatch_host_enum_stages`'s body with the two-phase version:

```python
def dispatch_host_enum_stages(stages: list[dict], *, gate, runner_fn) -> list[tuple[str, str]]:
    pairs: list[tuple[dict, str]] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in HOST_ENUM_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        # The theory's `host` is an LLM-chosen enumeration TARGET -- unlike
        # recon.discover(), whose targets come deterministically from the
        # scope file. Must be fail-closed gated BEFORE dispatch, not just its
        # results after, or a theory naming an out-of-scope zone would run a
        # real tool against it. This check stays serial, before any wave
        # submission -- parallelizing dispatch must never parallelize (or
        # skip) this gate.
        if not _valid_host(target.strip().lower()) or not gate.allows("https://" + target):
            continue
        pairs.append((stage, target))

    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for _pair, res in _dispatch_targets(pairs, runner_fn=runner_fn):
        if res is None:
            continue
        stdout = getattr(res, "stdout", "") or ""
        for line in stdout.splitlines():
            h = line.strip().lower()
            if not h or h in seen or not _valid_host(h):
                continue
            if not gate.allows("https://" + h):
                continue
            seen.add(h)
            out.append((h, "core"))
    return out
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -v`
Expected: PASS — all pre-existing host-enum tests plus the 3 new ones.

- [ ] **Step 5: Commit**

```bash
git add agent/recon_dispatch.py agent/tests/test_recon_dispatch.py
git commit -m "feat(recon): parallelize dispatch_host_enum_stages via wave.run_wave

Slow enum tools (shuffledns in particular) now overlap in wall-clock time
instead of running strictly one after another, reusing the exact
executor HUNT_WAVE_WIDTH already relies on rather than a new concurrency
primitive. The fail-closed target scope-gate stays entirely in the serial
filtering phase, before any tool call is submitted to the wave. Public
signature/return shape unchanged; all pre-existing tests pass unmodified."
```

---

### Task 3: Parallelize `dispatch_content_discovery_stages` via the same helper

**Files:**
- Modify: `agent/recon_dispatch.py`
- Test: `agent/tests/test_recon_dispatch.py`

**Interfaces:**
- Consumes: `_dispatch_targets` (Task 2, already in this file — do not duplicate it).
- Modifies: `dispatch_content_discovery_stages`'s internals only (signature/return shape unchanged).

- [ ] **Step 1: Write the failing tests**

Append to `agent/tests/test_recon_dispatch.py`:

```python
def test_content_discovery_dispatch_runs_multiple_stages_concurrently(monkeypatch):
    import time
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 2)
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WALL_S", 5.0)

    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"},
              {"tool": "waybackurls", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        time.sleep(0.2)
        return _Res(f"https://{target}/api/x?id=1\n")

    start = time.monotonic()
    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    elapsed = time.monotonic() - start

    assert elapsed < 0.35
    urls = {r["url"] for r in result}
    assert "https://a.example.com/api/x?id=1" in urls
    assert "https://b.example.com/api/x?id=1" in urls


def test_content_discovery_dispatch_width1_stays_sequential_and_correct(monkeypatch):
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 1)

    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res("https://a.example.com/api/users?id=1\n")

    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    urls = {r["url"] for r in result}
    assert "https://a.example.com/api/users?id=1" in urls


def test_content_discovery_dispatch_one_stage_error_does_not_abort_others(monkeypatch):
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 2)

    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"},
              {"tool": "waybackurls", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        if target == "a.example.com":
            raise RuntimeError("tool crashed")
        return _Res(f"https://{target}/ok\n")

    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    urls = {r["url"] for r in result}
    assert urls == {"https://b.example.com/ok"}
```

All pre-existing `dispatch_content_discovery_stages`/`CONTENT_DISCOVERY_TOOLS` tests (from Part 4 Plan A) must keep passing unmodified.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -k "content_discovery_dispatch_runs_multiple or content_discovery_dispatch_width1 or content_discovery_dispatch_one_stage_error" -v`
Expected: FAIL — the concurrency test's timing assertion fails (still serial, ~0.4s not <0.35s) since the function hasn't been refactored yet.

- [ ] **Step 3: Refactor `dispatch_content_discovery_stages`**

Replace its body with the two-phase version (reusing `_dispatch_targets` from Task 2 — do not add a second helper):

```python
def dispatch_content_discovery_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]:
    pairs: list[tuple[dict, str]] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in CONTENT_DISCOVERY_TOOLS:
            continue
        host = stage.get("host")
        if not host:
            continue
        h = host.strip().lower()
        # Same fail-closed target gate dispatch_host_enum_stages uses -- stays
        # serial, before any wave submission.
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        # waybackurls takes a bare host; gobuster/dirsearch need a full target URL.
        dispatch_target = h if tool == "waybackurls" else target_url(h)
        pairs.append((stage, dispatch_target))

    out: list[dict] = []
    seen: set[tuple] = set()
    for pair, res in _dispatch_targets(pairs, runner_fn=runner_fn):
        if res is None:
            continue
        stage, dispatch_target = pair
        tool = stage["tool"]
        h = stage["host"].strip().lower()
        stdout = getattr(res, "stdout", "") or ""
        if tool in ("gobuster", "dirsearch"):
            urls = _ffuf_urls(dispatch_target, stdout, gate.allows)
        else:
            urls = _scope_lines(stdout, gate.allows)
        for u in urls:
            try:
                ep = url_to_endpoint(u)
                for cls, param, tier, rank in endpoint_vuln_classes(ep):
                    key = (u, param, cls)
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append({"url": u, "host": h, "param": param,
                                "vuln_class": cls, "impact_tier": tier,
                                "rank_boost": rank, "method": "GET",
                                "resource": ep.get("path", ""),
                                "case": "recon-endpoint", "source": "recon-dispatch"})
            except Exception:
                continue
    return out
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -v`
Expected: PASS — every test in the file (host-enum + content-discovery, Plan A and Plan B).

- [ ] **Step 5: Run the orchestrator tests that exercise both dispatch functions end-to-end**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k "dispatches_host_enum or dispatches_content_discovery or recon_theory_stages" -v`
Expected: PASS — confirms the orchestrator's existing call sites (unchanged by this plan) still work correctly against the refactored, now-parallel dispatch functions.

- [ ] **Step 6: Commit**

```bash
git add agent/recon_dispatch.py agent/tests/test_recon_dispatch.py
git commit -m "feat(recon): parallelize dispatch_content_discovery_stages via wave.run_wave

Second dispatch function reuses the same _dispatch_targets helper Task 2
introduced -- slow content-discovery tools (gobuster/dirsearch brute-force)
now overlap in wall-clock time. Same fail-closed target gate stays serial,
same public signature/return shape, all pre-existing tests pass unmodified."
```

---

## Final verification (run once, after Task 3)

- [ ] Run the full agent suite:

Run: `python3 -m pytest agent/tests -q`
Expected: all PASS except the one already-known pre-existing unrelated failure
(`test_specialized_dispatch_uses_suspected_topn_and_seed` in
`agent/tests/test_orchestrator_phases.py` — confirmed present at this
plan's base commit, unrelated to recon dispatch). If you see any OTHER
failure, treat it as caused by this plan and investigate before reporting done.
