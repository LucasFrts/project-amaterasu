# Content-Discovery Stage Dispatch (Part 4, Plan A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend the recon-strategist dispatch mechanism (Part 3B-ii, already merged — currently only host-enum stages run) to a second stage category: content-discovery (`waybackurls`, `gobuster`, `dirsearch`). A theory naming one of these is now actually run, and its discovered URLs become ranked, class-tagged hunt surface — exactly the way `agent/orchestrator.py`'s existing fingerprint pass already turns katana/gau/ffuf output into surface via `_fingerprint_endpoint_surface`. This is explicitly Plan A of Part 4 (serial dispatch, proving the category works) — Plan B (parallelizing slow stages via `HUNT_WAVE_WIDTH`) is a separate, later plan that builds on this one. Port-scan (`naabu`), screenshots (`gowitness`), and param-discovery (`arjun`) each need their own design decision about what a "successful" dispatch produces and are explicitly deferred, not attempted here.

**Architecture:** One additive piece: `agent/recon_dispatch.py` (already home to `dispatch_host_enum_stages` from Part 3B-ii) gets a sibling function, `dispatch_content_discovery_stages`, that parses only the content-discovery-category stages and returns ranked, class-tagged surface dicts — the exact shape `_fingerprint_endpoint_surface` already produces (`url/host/param/vuln_class/impact_tier/rank_boost/method/resource/case/source`). It reuses `agent.endpoint_matrix.url_to_endpoint`/`endpoint_vuln_classes` (the same classifier `_fingerprint_endpoint_surface` uses) and `agent.fingerprint._scope_lines`/`_ffuf_urls` (the same line-parsers the existing katana/gau/ffuf merge already uses) — no new parsing logic invented, only recombined for a new tool set. `agent/orchestrator.py`'s triage block (already dispatching host-enum stages) gets one more call, right alongside it, calling `sd.add_surface(...)` on the result.

**Tech Stack:** Python 3.10, pytest.

## Global Constraints

- Reuse, don't duplicate: `_scope_lines` and `_ffuf_urls` are imported from `agent.fingerprint` (they are private-by-convention `_`-prefixed functions, but this codebase already reuses another module's private-by-convention helpers directly — e.g. `agent.recon_strategist` imports `agent.strategist.state_digest` — so this is consistent with established precedent, not a new pattern). Do not copy their logic into `agent/recon_dispatch.py`.
- `url_to_endpoint`/`endpoint_vuln_classes` (from `agent.endpoint_matrix`) are reused exactly as `_fingerprint_endpoint_surface` in `agent/orchestrator.py:2027-2042` uses them — same try/except-per-endpoint fail-open pattern (`except Exception: continue`), same output dict shape, `"source"` field distinguishing this producer (use `"recon-dispatch"`, not `"fingerprint"`, so provenance stays traceable).
- The theory's `host` field is an LLM-chosen enumeration TARGET (same class of risk Part 3B-ii's final review found and fixed for host-enum) — it MUST be scope-gated (`gate.allows(...)`) and validity-checked (`agent.recon._valid_host`) BEFORE being turned into a URL and dispatched, exactly like `dispatch_host_enum_stages` already does. Do not skip this check because "it's just content discovery, not enumeration" — the risk (an LLM-chosen out-of-scope target reaching a real tool) is identical.
- `gobuster`/`dirsearch` need a full target URL (`agent.targeturl.target_url(host)`), not a bare host — their registry `invoke` templates substitute `{target}` directly into a URL-shaped command (`gobuster dir -u {target} ...`). `waybackurls` takes a bare host/domain per its own registry entry (`waybackurls {target}`) — do not apply `target_url()` to it.
- This plan does NOT touch `naabu`, `gowitness`, or `arjun` — those tool names in a theory's stages are ignored (not an error), exactly like every non-host-enum tool is already ignored by `dispatch_host_enum_stages` today.
- This plan does NOT implement parallel dispatch (`HUNT_WAVE_WIDTH`) — that is Part 4 Plan B, a separate later plan.

---

### Task 1: `dispatch_content_discovery_stages` — parse, gate, classify

**Files:**
- Modify: `agent/recon_dispatch.py` (add alongside the existing `dispatch_host_enum_stages`)
- Test: `agent/tests/test_recon_dispatch.py` (add alongside the existing tests)

**Interfaces:**
- Consumes: `agent.recon._valid_host` (already imported in this file), `agent.fingerprint._scope_lines`, `agent.fingerprint._ffuf_urls`, `agent.endpoint_matrix.url_to_endpoint`/`endpoint_vuln_classes`, `agent.targeturl.target_url` (all new imports for this file).
- Produces: `CONTENT_DISCOVERY_TOOLS: frozenset[str]` (`{"waybackurls", "gobuster", "dirsearch"}`) and
  `dispatch_content_discovery_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]`
  — returns surface-shaped dicts: `{"url": str, "host": str, "param": str, "vuln_class": str, "impact_tier": int, "rank_boost": int, "method": "GET", "resource": str, "case": "recon-endpoint", "source": "recon-dispatch"}`, one per (endpoint, matched vuln_class) pair, deduplicated by `(url, param, vuln_class)` (the same key `Subdomain.add_surface` itself dedupes by — so a caller can safely `sd.add_surface(...)` the whole returned list without pre-deduping against existing surface, exactly like `_fingerprint_endpoint_surface`'s caller does today).

- [ ] **Step 1: Write the failing tests**

```python
from amaterasu.agent.recon_dispatch import (
    HOST_ENUM_TOOLS, CONTENT_DISCOVERY_TOOLS,
    dispatch_host_enum_stages, dispatch_content_discovery_stages,
)


def test_content_discovery_tools_set_is_exactly_the_three_registered_tools():
    assert CONTENT_DISCOVERY_TOOLS == frozenset({"waybackurls", "gobuster", "dirsearch"})


def test_content_discovery_dispatch_runs_only_content_discovery_stages():
    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"},
              {"tool": "amass", "host": "a.example.com", "reason": "not this category"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(tool)
        return _Res("")

    dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert calls == ["waybackurls"]   # amass is NOT a content-discovery tool


def test_waybackurls_output_becomes_ranked_surface():
    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        assert target == "a.example.com"   # waybackurls takes a bare host, not a URL
        return _Res("https://a.example.com/api/users?id=1\n")

    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert len(result) >= 1
    urls = {r["url"] for r in result}
    assert "https://a.example.com/api/users?id=1" in urls
    for r in result:
        assert r["source"] == "recon-dispatch"
        assert r["case"] == "recon-endpoint"
        assert r["host"] == "a.example.com"


def test_gobuster_output_becomes_ranked_surface_via_target_url():
    stages = [{"tool": "gobuster", "host": "a.example.com", "reason": "r"}]
    seen_targets = []

    def runner_fn(tool, target):
        seen_targets.append(target)
        return _Res("/admin\n")   # gobuster -q prints bare matched paths

    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert seen_targets == ["https://a.example.com"]   # gobuster needs target_url(), not a bare host
    urls = {r["url"] for r in result}
    assert any(u.endswith("/admin") for u in urls)


def test_content_discovery_dispatch_never_calls_runner_on_out_of_scope_target():
    stages = [{"tool": "waybackurls", "host": "out-of-scope.evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(target)
        return _Res("https://out-of-scope.evil.com/x\n")

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_content_discovery_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []
    assert result == []


def test_content_discovery_dispatch_drops_out_of_scope_result_urls():
    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"}]

    class _OnlyTargetInScope:
        def allows(self, url):
            return "a.example.com" in url and "evil.com" not in url

    def runner_fn(tool, target):
        return _Res("https://a.example.com/ok\nhttps://evil.com/leaked\n")

    result = dispatch_content_discovery_stages(
        stages, gate=_OnlyTargetInScope(), runner_fn=runner_fn)
    urls = {r["url"] for r in result}
    assert "https://a.example.com/ok" in urls
    assert not any("evil.com" in u for u in urls)


def test_content_discovery_dispatch_ignores_tool_result_when_runner_raises():
    def runner_fn(tool, target):
        raise RuntimeError("tool crashed")
    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"}]
    assert dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn) == []


def test_content_discovery_dispatch_handles_empty_stages_list():
    assert dispatch_content_discovery_stages([], gate=_AllowAll(), runner_fn=lambda t, x: _Res()) == []
```

Add these to the existing `agent/tests/test_recon_dispatch.py` (it already defines `_Res` and `_AllowAll` at the top of the file — reuse them, don't redefine).

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -k content_discovery -v`
Expected: FAIL — `ImportError: cannot import name 'CONTENT_DISCOVERY_TOOLS'`

- [ ] **Step 3: Add `dispatch_content_discovery_stages` to `agent/recon_dispatch.py`**

Add these imports to the top of `agent/recon_dispatch.py` (alongside the existing `from amaterasu.agent.recon import _valid_host`):

```python
from amaterasu.agent.endpoint_matrix import endpoint_vuln_classes, url_to_endpoint
from amaterasu.agent.fingerprint import _ffuf_urls, _scope_lines
from amaterasu.agent.targeturl import target_url

CONTENT_DISCOVERY_TOOLS = frozenset({"waybackurls", "gobuster", "dirsearch"})
```

Append the new function at the end of `agent/recon_dispatch.py`:

```python
def dispatch_content_discovery_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple] = set()
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in CONTENT_DISCOVERY_TOOLS:
            continue
        host = stage.get("host")
        if not host:
            continue
        # Same fail-closed target gate dispatch_host_enum_stages uses -- the
        # theory's host is LLM-chosen, not scope-derived.
        h = host.strip().lower()
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        # waybackurls takes a bare host; gobuster/dirsearch need a full target URL
        # (their registry invoke templates substitute {target} into a URL-shaped
        # command, e.g. "gobuster dir -u {target} ...").
        dispatch_target = h if tool == "waybackurls" else target_url(h)
        try:
            res = runner_fn(tool, dispatch_target)
        except Exception:
            continue
        stdout = getattr(res, "stdout", "") or ""
        if tool == "gobuster" or tool == "dirsearch":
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
Expected: PASS (all — the 7 existing host-enum tests plus the ~7 new content-discovery tests)

- [ ] **Step 5: Commit**

```bash
git add agent/recon_dispatch.py agent/tests/test_recon_dispatch.py
git commit -m "feat(recon): dispatch_content_discovery_stages parses+classifies ReconTheory content-discovery stages

Second stage category the recon-strategist dispatch mechanism can act on
(Part 4 Plan A). Reuses agent.fingerprint's _scope_lines/_ffuf_urls line
parsers and agent.endpoint_matrix's url_to_endpoint/endpoint_vuln_classes
classifier -- the exact machinery _fingerprint_endpoint_surface already
uses for katana/gau/ffuf -- rather than reinventing URL-to-surface
conversion. Same fail-closed target gate as dispatch_host_enum_stages.
Not yet wired into the orchestrator -- that's the next task."
```

---

### Task 2: Wire `dispatch_content_discovery_stages` into the orchestrator's triage phase

**Files:**
- Modify: `agent/orchestrator.py` (immediately after the existing host-enum dispatch call inside the `if recon_strategist is not None:` block)
- Test: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `agent.recon_dispatch.dispatch_content_discovery_stages(stages, gate=, runner_fn=)` (Task 1).
- Produces: content-discovery-derived surface entries are added via `sd.add_surface(...)`, the same call already used for `_fingerprint_endpoint_surface`'s output.

- [ ] **Step 1: Find the current exact structure of the dispatch block**

Run: `grep -n "recon_strategist is not None\|dispatch_host_enum_stages\|recon_dispatch" agent/orchestrator.py`

Read the surrounding ~15 lines to confirm the exact current nesting (it should match: `if recon_strategist is not None: theory = ...; sd.state[...] = ...; sd.save(); if theory and theory.stages: ... dispatch_host_enum_stages ... for new_host, tier in new_hosts: apex.add_subdomain(...)`). If it doesn't match this shape, STOP and report NEEDS_CONTEXT rather than guessing.

- [ ] **Step 2: Write the failing test**

Add to `agent/tests/test_orchestrator.py`, following the exact `run()`/`FakeProvider`/`Apex` pattern the existing `test_triage_phase_dispatches_host_enum_stages_and_adds_new_subdomain` test uses (same file, read it for the pattern — including the fix that host names must genuinely match the `in_scope` pattern, e.g. `"h0.t.com"` not bare `"h0"`, and that `run()` returns its own `Apex` instance which must be the one read from afterward):

```python
def test_triage_phase_dispatches_content_discovery_stages_and_adds_surface(tmp_path):
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "waybackurls", '
                          '"host": "h0.t.com", "reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target):
        if tool == "waybackurls":
            return _Res("https://h0.t.com/api/users?id=1\n")
        return _Res("")

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    surface = apex.subdomain("h0.t.com").state.get("surface", [])
    assert any(s["url"] == "https://h0.t.com/api/users?id=1" for s in surface)
```

If the actual `run_triage_batch` reply shape doesn't match `triage_batch_reply` above, correct it against `agent/triage.py:run_triage_batch`'s real parsing before assuming a bug in your new code — same caveat as the earlier host-enum dispatch task.

- [ ] **Step 3: Run the test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k dispatches_content_discovery -v`
Expected: FAIL — `assert any(...)` is `False` (nothing dispatches content-discovery stages yet).

- [ ] **Step 4: Wire the dispatch call**

In `agent/orchestrator.py`, inside the `if recon_strategist is not None:` block, right after the existing host-enum dispatch's:

```python
                        if new_hosts:
                            elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                      detail={"new_hosts": [h for h, _ in new_hosts]})
```

add (still inside the same `if theory and theory.stages:` block):

```python
                        from amaterasu.agent.recon_dispatch import dispatch_content_discovery_stages
                        new_surface = dispatch_content_discovery_stages(
                            theory.stages, gate=gate, runner_fn=runner_fn)
                        if new_surface:
                            sd.add_surface(new_surface)
                            elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                      detail={"new_surface_count": len(new_surface)})
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k dispatches_content_discovery -v`
Expected: PASS

- [ ] **Step 6: Run the full orchestrator + recon_dispatch test files**

Run: `python3 -m pytest agent/tests/test_orchestrator.py agent/tests/test_recon_dispatch.py -q`
Expected: all PASS.

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(recon): dispatch ReconTheory content-discovery stages into hunt surface

Second stage category wired end-to-end (Part 4 Plan A): a theory naming
waybackurls/gobuster/dirsearch now actually runs through the scope-gated
runner_fn, and discovered URLs become ranked, class-tagged surface via the
same endpoint-matrix classifier the existing katana/gau/ffuf fingerprint
merge already uses. naabu/gowitness/arjun remain unwired (each needs its
own design decision); parallel dispatch (HUNT_WAVE_WIDTH) is Part 4 Plan B."
```

---

## Final verification (run once, after Task 2)

- [ ] Run the full agent suite:

Run: `python3 -m pytest agent/tests -q`
Expected: all PASS (same baseline count plus the ~14 new tests from Tasks 1-2).
