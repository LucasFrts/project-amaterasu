# Phase Extraction (Part 1: recon/fingerprint/triage/cve_analyst/auth_hunt/report) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extract six of `orchestrator.py`'s eight inline phase blocks
(`recon`, `fingerprint`, `triage`, `cve_analyst`, `auth_hunt`, `report`) out of
the monolithic `run()` function into standalone, independently-callable
`_run_<phase>(...)` functions — with byte-identical behavior, proven by a
characterization test run after every single extraction.

**Architecture:** `run()` today inlines each phase as a block guarded by
`if "<phase>" in phases:` inside one ~940-line function, closing over ~20
local variables (`apex`, `gate`, `elog`, `provider`, `pick`, etc). Each task
here cuts one phase's block into a module-level function taking the specific
locals it needs as explicit keyword parameters — mirroring the codebase's own
existing pattern for this (`_run_consult`, already a module-level function
taking `apex, sub, sd, ledger, heavy, in_scope, provider, pick, intel,
set_phase` as params). `run()`'s call site becomes one line invoking the new
function with those same locals. No behavior change; the characterization
test in Task 1 is the regression gate re-run after every task.

**Tech Stack:** Python 3, pytest. Run pytest from INSIDE the repo
(`conftest.py` roots imports; no PYTHONPATH).

**Spec:** `docs/superpowers/specs/2026-08-29-hackbot-toolkit-direction-design.md`
(Component 1 — this plan implements ONLY Component 1, and only 6 of its 8
phases; see Scope Note below).

## Scope Note (read before starting)

The spec's Component 1 names all 8 `PHASES`. Reading the actual code
(`agent/orchestrator.py:952-1429`) shows `hunt` is not a clean sequential
block like the other seven — it sets up shared mutable state (a
`PendingLeads` queue, a `ConsultLedger`, an `analyst_cache`, a `Strategist`)
BEFORE a budget-bounded loop that also runs per-candidate `validate` calls
and a transient `"analyst"` phase-flip marker internally. Extracting `hunt`
safely is a materially larger, higher-risk task than the other six combined.
This plan deliberately extracts the six low-coupling phases first (proving
the characterization-test technique on lower-risk code), and defers
`hunt`/`validate` extraction to a follow-up plan once this one is merged.
Components 2-5 of the spec (MCP server, directives type, run_pipeline tool)
also wait for that follow-up, since the `phases` MCP server's tool list
needs `phase_hunt`/`phase_validate` to be useful.

## Global Constraints

- Package rooting: imports `amaterasu.<sub>`; pytest runs from INSIDE this
  repo (`conftest.py` roots imports on the parent, no PYTHONPATH prefix).
- Never delete or weaken an existing test; if a refactor changes a variable
  name, update the test's reference to it — never its assertion values.
- Every task's only observable effect must be **zero** — the characterization
  test (Task 1) must still pass, unmodified, after every subsequent task.
- `_set_phase(phase)` call-site placement is significant and inconsistent
  across the six blocks (some call it unconditionally before the `if
  "<phase>" in phases:` guard, others call it inside the guard) — Task
  instructions below call out each block's actual placement; preserve it
  exactly, do not "normalize" it as part of this refactor.
- Follow the existing codebase convention (`_run_consult`, already
  module-level) for the new functions' shape: plain functions taking the
  closures they need as explicit keyword parameters, defined above `def
  run(` in `agent/orchestrator.py`. No new shared context object/dataclass —
  YAGNI; the spec's "PhaseCtx" language is illustrative, not a hard
  requirement, and the codebase's own established pattern is plain params.

---

### Task 1: Characterization test — the regression gate for every later task

**Files:**
- Modify: `agent/tests/test_orchestrator.py` (add one test near
  `test_run_mock_end_to_end`, which it reuses as its scenario)

**Interfaces:**
- Consumes: `amaterasu.agent.orchestrator.run` (existing signature, unchanged
  by this task), `FakeProvider`, `_Res`, `_Hit` (all already defined in this
  test file, used by `test_run_mock_end_to_end`).
- Produces: nothing new for other tasks to depend on — this IS the gate,
  re-run (unmodified) as the last step of every subsequent task.

- [ ] **Step 1: Write the characterization test**

Add this test to `agent/tests/test_orchestrator.py`, directly after
`test_run_mock_end_to_end` (it reuses that test's exact fixture setup —
copy the body, do not import/call the other test function):

```python
def test_phase_extraction_characterization(tmp_path, monkeypatch):
    """Golden-output anchor for the Part-1 phase-extraction refactor (recon/
    fingerprint/triage/cve_analyst/auth_hunt/report). Every extraction task
    in docs/superpowers/plans/2026-08-29-phase-extraction-part1.md must leave
    this test's assertions UNCHANGED — any diff here means the refactor
    altered observable behavior, not just code location."""
    ingested = []

    class _SpyStore:
        def add(self, records):
            ingested.extend(records)

    class _SpyWriter:
        def __init__(self, store):
            self.store = store

    store = _SpyStore()
    monkeypatch.setattr(
        "amaterasu.agent.orchestrator.build_run_memory",
        lambda apex_dir, run_id: (store, _SpyWriter(store)))

    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\nevil.com\n")
        return _Res("")

    def query_fn(text):
        return [_Hit("CVE-1", "watchstack", 0, ["lfi"])]

    provider = FakeProvider([
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.5,"evidence":""}]\n```',
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl https://api.t.com/x","request":"GET /x HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        '```json\n{"summary":"1 confirmed"}\n```',
    ])
    seed_surface = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]

    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    apex = _orch.run("t.com", in_scope=["*.t.com"], out_scope=[],
                     base=tmp_path, provider=provider, runner_fn=runner_fn,
                     query_fn=query_fn, seed_surface=seed_surface, max_hunts=4)

    # --- full golden snapshot: every phase's observable output in one place ---
    assert apex.state["phase"] == "report"
    hosts = sorted(s["host"] for s in apex.state["subdomains"])
    assert hosts == ["api.t.com"]                          # recon: scope filter held
    fp = apex.subdomain("api.t.com").state.get("fingerprint")
    assert fp is not None                                   # fingerprint: ran, wrote a result
    assert apex.subdomain("api.t.com").state.get("suspected") is not None  # triage: ran
    assert "definitive_cves" in apex.subdomain("api.t.com").state          # cve_analyst: ran
    assert any(rec.claim == "CVE-1" for rec in ingested)     # cve_analyst intel write-through
    assert len(apex.state["confirmed"]) == 1                # hunt+validate: unchanged
    assert apex.state["confirmed"][0]["host"] == "api.t.com"
    assert (tmp_path / "t.com" / "report.md").exists()       # report: ran
    report_text = (tmp_path / "t.com" / "report.md").read_text()
    assert "1 confirmed" in report_text                      # report: exact LLM body preserved
    events = [json.loads(l) for l in
             (tmp_path / "t.com" / "events.jsonl").read_text().splitlines() if l.strip()]
    phase_changes = [e["detail"]["new"] for e in events if e["type"] == "phase_change"]
    assert phase_changes == ["recon", "fingerprint", "triage", "cve_analyst",
                             "hunt", "auth_hunt", "report"]   # exact phase ORDER preserved
```

Add `import json` at the top of `agent/tests/test_orchestrator.py` if not
already imported (check first — most orchestrator tests already parse
`events.jsonl`, so it is very likely already there).

- [ ] **Step 2: Run it and confirm it PASSES right now**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k phase_extraction_characterization -v`
Expected: PASS. This is a characterization test, not new behavior — it must
be green BEFORE any extraction starts. If it fails, STOP: read the actual
`events.jsonl` phase_change sequence and fingerprint/suspected/confirmed
values `test_run_mock_end_to_end` already produces, and correct the
assertions to match reality (don't force a wrong expectation to pass).

- [ ] **Step 3: Commit**

```bash
git add agent/tests/test_orchestrator.py
git commit -m "test(orchestrator): add phase-extraction characterization anchor

Golden-output test for the Part-1 orchestrator refactor (recon/fingerprint/
triage/cve_analyst/auth_hunt/report extraction). Every later task in this
plan must leave its assertions unchanged; a diff here means the refactor
altered behavior, not just code location.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: Extract `_run_recon`

**Files:**
- Modify: `agent/orchestrator.py` (new function above `def run(`; call site
  at `agent/orchestrator.py:657-687`)

**Interfaces:**
- Produces: `_run_recon(apex_host: str, gate: ScopeGate, runner_fn, apex: Apex,
  egress: str, vpn_check_fn, elog: EventLog) -> None`. Mutates `apex`
  (subdomains added, language variants tagged) and `elog` (emits
  `lang_group`) as its only effects — same as the inline block today.

**Note on `_set_phase`:** in the current code, `_set_phase("recon")` (line
657) is called **unconditionally**, BEFORE the `if "recon" in phases:` guard
(line 660) — i.e. the phase marker flips to `"recon"` even on a run that
excludes it from `--phases`. Preserve this: `_set_phase("recon")` stays a
direct call in `run()`, OUTSIDE the new function and OUTSIDE the
`if "recon" in phases:` block that wraps the new function call.

- [ ] **Step 1: Add the new function**

Add this function to `agent/orchestrator.py`, directly above `def run(`
(currently the function starting at line 595):

```python
def _run_recon(apex_host: str, gate: ScopeGate, runner_fn, apex: "Apex",
               egress: str, vpn_check_fn, elog: "EventLog") -> None:
    """recon: discover in-scope subdomains. Extracted verbatim from the former
    inline block in run() (Part 1 phase-extraction, 2026-08-29) — behavior
    unchanged, see the characterization test in test_orchestrator.py."""
    if egress != "off" and not vpn_check_fn():
        # Egress pool down + host has no VPN. Fail closed: skip recon rather
        # than dispatch tools that would leak the bare real IP. No hosts exist
        # yet, so nothing to mark — just skip with a clear next step.
        print("orchestrator: egress down — recon skipped (fail-closed, no "
              "bare-IP dispatch). Bring the pool up: arsenal/docker/egress-up.sh")
        hosts = []
    else:
        hosts = recon_mod.discover(
            apex_host, gate, runner_fn=runner_fn, log=print,
            known_hosts={s["host"] for s in apex.state["subdomains"]})
    for host, host_tier in hosts:
        apex.add_subdomain(host, live=True, tech=[], tier=host_tier)
    # Group language variants (pt./de.<apex>) under the canonical apex so the
    # SAME app isn't fingerprinted/hunted N times and doesn't clutter the map.
    vmap = apex.tag_language_variants(apex_host)
    if vmap:
        from collections import Counter
        for canon, n in Counter(vmap.values()).items():
            elog.emit("lang_group", host=canon, phase="recon",
                      detail={"canonical": canon, "variant_count": n,
                              "variants": sorted(k for k, v in vmap.items() if v == canon)})
        print(f"recon: grouped {len(vmap)} language-variant host(s) under "
              f"{len(set(vmap.values()))} canonical(s) — hunting the canonical only")
    if not hosts:
        print("orchestrator: recon found 0 in-scope hosts — nothing to rank or "
              "hunt. (scope patterns? arsenal container down? no egress?)")
```

- [ ] **Step 2: Replace the call site**

In `run()`, replace lines 657-687 (from `_set_phase("recon")` through the
`if not hosts:` block's closing `print(...)`) with:

```python
    _set_phase("recon")

    # recon: discover in-scope subdomains
    if "recon" in phases:
        _run_recon(apex_host, gate, runner_fn, apex, egress, vpn_check_fn, elog)
```

- [ ] **Step 3: Run the characterization test**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k phase_extraction_characterization -v`
Expected: PASS, unmodified assertions.

- [ ] **Step 4: Run the full agent suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (no regression in any other orchestrator test — recon is
exercised by several).

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py
git commit -m "refactor(orchestrator): extract _run_recon from run() (Part 1, phase 1/6)

Pure move — the recon block becomes a standalone module-level function
taking its closures as explicit params, called from run() unchanged in
placement (_set_phase(\"recon\") stays unconditional, outside the phases
guard, exactly as before). No behavior change; characterization test green.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: Extract `_run_fingerprint`

**Files:**
- Modify: `agent/orchestrator.py` (new function above `def run(`; call site
  at `agent/orchestrator.py:691-771`)

**Interfaces:**
- Produces: `_run_fingerprint(apex: "Apex", tier: str, runner_fn, gate:
  ScopeGate, fingerprint_workers: int, egress: str, vpn_check_fn,
  memory_writer, elog: "EventLog") -> None`. Mutates `apex` (per-host
  `fingerprint`/`surface` state, `tech` field, saved to disk) as its only
  effect — same as today.

**Note on `_set_phase`:** unlike recon, `_set_phase("fingerprint")` (line
692) is called INSIDE the `if "fingerprint" in phases:` guard (line 691) —
keep it that way: the call to `_set_phase("fingerprint")` moves INTO the new
function, as its first line.

- [ ] **Step 1: Add the new function**

Add above `def run(` (after `_run_recon`):

```python
def _run_fingerprint(apex: "Apex", tier: str, runner_fn, gate: ScopeGate,
                     fingerprint_workers: int, egress: str, vpn_check_fn,
                     memory_writer, elog: "EventLog") -> None:
    """fingerprint: deterministic tech (server + client + JS) per live host,
    parallel, tier-filtered, skip hosts already fingerprinted. Extracted
    verbatim (Part 1 phase-extraction, 2026-08-29)."""
    _set_phase("fingerprint")
    wanted_tiers = {"core", "internal"} if tier == "all" else {tier}
    targets = [s["host"] for s in apex.state["subdomains"]
               if s.get("tier", "core") in wanted_tiers
               and not s.get("variant_of")            # skip language variants
               and not apex.subdomain(s["host"]).state.get("fingerprint")]
    core_hosts = {s["host"] for s in apex.state["subdomains"]
                  if s.get("tier", "core") == "core"}

    if egress != "off" and not vpn_check_fn():
        for s in apex.state["subdomains"]:
            sd = apex.subdomain(s["host"])
            if not sd.state.get("fingerprint"):
                sd.state["fingerprint_failed"] = True
                sd.state["fingerprint"] = None
                sd.save()
        print("orchestrator: egress down — fingerprint skipped, hosts marked "
              "fingerprint_failed (fail-closed, no bare-IP dispatch)")
    else:
        def _job(host: str):
            try:
                return host, fingerprint_mod.collect(host, runner_fn=runner_fn,
                                                      in_scope_fn=gate.allows,
                                                      fuzz_ok=host in core_hosts)
            except Exception as exc:
                return host, exc

        if targets:
            with ThreadPoolExecutor(max_workers=fingerprint_workers) as ex:
                for host, fp in ex.map(_job, targets):
                    if isinstance(fp, Exception):
                        print(f"fingerprint {host}: ERROR {fp}")
                        continue
                    sd = apex.subdomain(host)
                    sd.set_fingerprint(fp)
                    recon_surf = _fingerprint_endpoint_surface(fp, host)
                    if recon_surf:
                        sd.add_surface(recon_surf)
                    secs = (fp.get("js", {}) or {}).get("secrets", []) or []
                    if secs:
                        if memory_writer is not None:
                            try:
                                from amaterasu.agent.memory.intel_ingest import secret_records
                                memory_writer.store.add(secret_records(host, secs))
                            except Exception:
                                pass
                        cred_surf = _credential_surface(secs, host)
                        if cred_surf:
                            sd.add_surface(cred_surf)
                    maps = (fp.get("js", {}) or {}).get("sourcemaps", []) or []
                    if maps:
                        try:
                            from amaterasu.agent import js_api_miner as _jm
                            from amaterasu.agent.targeturl import (
                                loopback_host_egress as _lb, target_url as _turl)
                            _base = _turl(host).rstrip("/")
                            _fetch = _jm._direct_get if _lb(_base) else _jm._proxy_get
                            sm_surf = _sourcemap_surface(maps, host, base_url=_base, fetch_fn=_fetch)
                            if sm_surf:
                                sd.add_surface(sm_surf)
                        except Exception:
                            pass
                    tech = fingerprint_mod.flat_tech(fp)
                    sub = next(s for s in apex.state["subdomains"] if s["host"] == host)
                    sub["tech"] = tech
                    apex.save()
                    print(f"fingerprint {host}: tech={tech} "
                          f"cve={fp['server']['cve']} js={len(fp['js']['endpoints'])}")
```

Note: `_run_fingerprint` calls the module-level `_set_phase`, but `_set_phase`
is currently defined as a CLOSURE inside `run()` (it captures `apex` and
`elog` from the enclosing scope — see `run()`'s own `def _set_phase(phase):`
around line 651). A module-level `_run_fingerprint` cannot see that closure.
Add `elog` as an explicit param and inline the phase-flip instead of calling
`_set_phase`:

```python
    old = apex.state.get("phase")
    apex.set_phase("fingerprint")
    elog.note_position(phase="fingerprint")
    elog.emit("phase_change", phase="fingerprint", detail={"old": old, "new": "fingerprint"})
```

Use this same 4-line inline pattern (substituting the phase name) in every
later task instead of calling `_set_phase(...)` — it is the exact body of the
`_set_phase` closure in `run()`, copied so the new module-level functions
don't need access to the closure.

- [ ] **Step 2: Replace the call site**

Replace lines 691-771 in `run()` with:

```python
    # fingerprint: deterministic tech (server + client + JS) per live host, parallel,
    # tier-filtered, skip hosts already fingerprinted (cheap, idempotent re-runs)
    if "fingerprint" in phases:
        _run_fingerprint(apex, tier, runner_fn, gate, fingerprint_workers,
                         egress, vpn_check_fn, memory_writer, elog)
```

- [ ] **Step 3: Run the characterization test, then the full suite**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k phase_extraction_characterization -v`
Expected: PASS.
Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add agent/orchestrator.py
git commit -m "refactor(orchestrator): extract _run_fingerprint from run() (Part 1, phase 2/6)

Pure move. _set_phase's closure body is inlined (module-level functions
can't see run()'s local closure) — same 4 lines apex.set_phase/note_position/
emit that _set_phase already runs, just written out. No behavior change;
characterization test green.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: Extract `_run_triage`

**Files:**
- Modify: `agent/orchestrator.py` (new function above `def run(`; call site
  at `agent/orchestrator.py:777-913`)

**Interfaces:**
- Produces: `_run_triage(apex: "Apex", provider, in_scope: list[str], model:
  str | None, context_text: str, recon_strategist_enabled: bool, gate:
  ScopeGate, runner_fn, elog: "EventLog") -> None`. Mutates `apex` (per-host
  `suspected`, `context_cves`, `recon_theory_stages`, `open_ports`,
  `surface`) — same as today.

**Note on `_set_phase`:** called inside the `if "triage" in phases:` guard
(line 778) — same inline-body substitution as Task 3, first line of the new
function.

- [ ] **Step 1: Add the new function**

Add above `def run(` (after `_run_fingerprint`) — this is the exact content
of `agent/orchestrator.py:778-913` today, moved verbatim with the phase-flip
inlined and the block's free variables turned into parameters:

```python
def _run_triage(apex: "Apex", provider, in_scope: list[str], model: str | None,
                context_text: str, recon_strategist_enabled: bool,
                gate: ScopeGate, runner_fn, elog: "EventLog") -> None:
    """triage: deterministic signals + fast analyst agent -> suspected classes.
    Extracted verbatim (Part 1 phase-extraction, 2026-08-29)."""
    old = apex.state.get("phase")
    apex.set_phase("triage")
    elog.note_position(phase="triage")
    elog.emit("phase_change", phase="triage", detail={"old": old, "new": "triage"})

    from amaterasu.agent.provider import FakeProvider
    mock = isinstance(provider, FakeProvider)
    recon_strategist = None
    if recon_strategist_enabled:
        from amaterasu.agent.recon_strategist import ReconStrategist
        from amaterasu.agent.strategist import StrategistLedger
        from amaterasu.agent.config import recon_strategist_budget
        recon_strategist = ReconStrategist(
            provider=provider, in_scope=in_scope,
            ledger=StrategistLedger(len(apex.state["subdomains"]),
                                    budget=recon_strategist_budget(len(apex.state["subdomains"]))),
            elog=elog)
    _feeder_cache: dict = {}
    if mock:
        _rag_query_fn = None
    else:
        from amaterasu.rag.query import query as _rq
        from amaterasu.rag.embed import Embedder
        from amaterasu.rag.store import Store
        _emb, _store = Embedder(), Store()
        def _rag_query_fn(text, k=6):
            return _rq(text, k=k, embedder=_emb, store=_store)
    eligible = [sub for sub in apex.state["subdomains"]
                if apex.subdomain(sub["host"]).state.get("fingerprint")]

    def _triage_score(sub):
        return _host_signal_score(apex.subdomain(sub["host"]).state.get("fingerprint", {}))

    ranked = sorted(eligible, key=_triage_score, reverse=True)
    sonnet_hosts = {s["host"] for s in ranked[:TRIAGE_SONNET_CAP]}

    for i in range(0, len(ranked), TRIAGE_BATCH_SIZE):
        chunk = ranked[i:i + TRIAGE_BATCH_SIZE]
        batch_items = []
        for sub in chunk:
            sd = apex.subdomain(sub["host"])
            fp = sd.state.get("fingerprint", {})
            context_cves = cve_match_mod.match_cves(fp)
            sd.state["context_cves"] = context_cves
            batch_items.append({"host": sub["host"], "fp": fp,
                                "cve_leads": _format_cve_leads(context_cves)})
        batch_score = max((_triage_score(sub) for sub in chunk), default=0)
        in_top = any(item["host"] in sonnet_hosts for item in batch_items)
        batch_model = triage_model_for(signal_score=batch_score, in_top=in_top, override=model)
        actual_model = (provider._ollama_model
                        if type(provider).__name__ == "OllamaProvider"
                        else batch_model)

        elog.note_position(host=None)
        results = triage_mod.run_triage_batch(
            batch_items, in_scope=in_scope, provider=provider,
            model=batch_model, context_text=context_text)

        batch_hosts = [item["host"] for item in batch_items]
        llm_call_id = elog.last_llm_call_id()
        for sub in chunk:
            sd = apex.subdomain(sub["host"])
            suspected = results.get(sub["host"], [])
            suspected = _merge_feeder_suspected(
                suspected, host=sub["host"],
                fingerprint=sd.state.get("fingerprint") or {},
                endpoints=sd.state.get("surface", []),
                provider=(None if mock else provider),
                rag_query_fn=_rag_query_fn, cache=_feeder_cache)
            sd.set_suspected(suspected)
            if recon_strategist is not None:
                theory = recon_strategist.suggest(
                    sub["host"], sd.state, trigger="post_triage",
                    lead_key=f"{sub['host']}:recon")
                sd.state["recon_theory_stages"] = theory.stages if theory else []
                sd.save()
                if theory and theory.stages:
                    from amaterasu.agent.recon_dispatch import dispatch_host_enum_stages
                    new_hosts = dispatch_host_enum_stages(
                        theory.stages, gate=gate, runner_fn=runner_fn)
                    for new_host, tier in new_hosts:
                        apex.add_subdomain(new_host, live=False, tech=[], tier=tier)
                    if new_hosts:
                        elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                  detail={"new_hosts": [h for h, _ in new_hosts]})
                    from amaterasu.agent.recon_dispatch import dispatch_content_discovery_stages
                    new_surface = dispatch_content_discovery_stages(
                        theory.stages, gate=gate, runner_fn=runner_fn)
                    if new_surface:
                        sd.add_surface(new_surface)
                        elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                  detail={"new_surface_count": len(new_surface)})
                    from amaterasu.agent.recon_dispatch import dispatch_port_scan_stages
                    new_ports = dispatch_port_scan_stages(
                        theory.stages, gate=gate, runner_fn=runner_fn)
                    if new_ports:
                        existing_ports = {(p["host"], p["port"])
                                          for p in sd.state.get("open_ports", [])}
                        added = [p for p in new_ports
                                if (p["host"], p["port"]) not in existing_ports]
                        if added:
                            sd.state.setdefault("open_ports", []).extend(added)
                            sd.save()
                            elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                      detail={"new_open_ports": len(added)})
                    from amaterasu.agent.recon_dispatch import dispatch_screenshot_stages
                    screenshotted = dispatch_screenshot_stages(
                        theory.stages, gate=gate, runner_fn=runner_fn)
                    if screenshotted:
                        elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                  detail={"screenshotted": screenshotted})
                    from amaterasu.agent.recon_dispatch import dispatch_param_discovery_stages
                    new_param_surface = dispatch_param_discovery_stages(
                        theory.stages, gate=gate, runner_fn=runner_fn)
                    if new_param_surface:
                        sd.add_surface(new_param_surface)
                        elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                  detail={"new_param_surface_count": len(new_param_surface)})
            elog.emit("triage_batch", host=sub["host"], phase="triage",
                      parent=llm_call_id,
                      detail={"batch_hosts": batch_hosts, "model": actual_model,
                              "requested_model": batch_model,
                              "suspected_count": len(suspected)})
            print(f"triage {sub['host']}: model={actual_model} suspected="
                  f"{[(s['vuln_class'], s['confidence']) for s in suspected]}")
```

- [ ] **Step 2: Replace the call site**

Replace lines 777-913 in `run()` with:

```python
    if "triage" in phases:
        _run_triage(apex, provider, in_scope, model, context_text,
                   recon_strategist_enabled, gate, runner_fn, elog)
```

- [ ] **Step 3: Run the characterization test, then the full suite**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k phase_extraction_characterization -v`
Expected: PASS.
Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add agent/orchestrator.py
git commit -m "refactor(orchestrator): extract _run_triage from run() (Part 1, phase 3/6)

Pure move, phase-flip inlined as in the fingerprint extraction. No behavior
change; characterization test green.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 5: Extract `_run_cve_analyst`

**Files:**
- Modify: `agent/orchestrator.py` (new function above `def run(`; call site
  at `agent/orchestrator.py:917-945`)

**Interfaces:**
- Produces: `_run_cve_analyst(apex: "Apex", in_scope: list[str], provider,
  pick, model: str | None, elog: "EventLog") -> None`. Mutates `apex`
  (per-host `definitive_cves`, saved to disk) — same as today.

**Note on `_set_phase`:** called inside the `if "cve_analyst" in phases:`
guard (line 918) — same inline-body substitution.

- [ ] **Step 1: Add the new function**

Add above `def run(` (after `_run_triage`):

```python
def _run_cve_analyst(apex: "Apex", in_scope: list[str], provider, pick,
                     model: str | None, elog: "EventLog") -> None:
    """cve_analyst: tool-enabled confirmation of the deterministic CVE
    candidates -> definitive CVEs (confirmed ones seed the hunt). Extracted
    verbatim (Part 1 phase-extraction, 2026-08-29)."""
    old = apex.state.get("phase")
    apex.set_phase("cve_analyst")
    elog.note_position(phase="cve_analyst")
    elog.emit("phase_change", phase="cve_analyst", detail={"old": old, "new": "cve_analyst"})

    for sub in apex.state["subdomains"]:
        sd = apex.subdomain(sub["host"])
        if "definitive_cves" in sd.state:
            continue
        fp = sd.state.get("fingerprint")
        if not fp:
            continue
        elog.note_position(host=sub["host"])
        candidates = sd.state.get("context_cves", [])
        if not candidates:
            sd.state["definitive_cves"] = []
            sd.save()
            continue
        playbook = tool_playbook_mod.format_playbook(
            tool_playbook_mod.recommend_tools(fp))
        analyst_model = pick("cve_analyst") if model else MODEL_MID
        definitive = cve_analyst_mod.run_cve_analyst(
            sub["host"], candidates, playbook, in_scope=in_scope,
            provider=provider, model=analyst_model, confirm=False)
        sd.state["definitive_cves"] = definitive
        sd.save()
        print(f"cve_analyst {sub['host']}: "
              f"{[(c.get('cve_id'), c.get('verdict')) for c in definitive]}")
```

- [ ] **Step 2: Replace the call site**

Replace lines 917-945 in `run()` with:

```python
    if "cve_analyst" in phases:
        _run_cve_analyst(apex, in_scope, provider, pick, model, elog)
```

- [ ] **Step 3: Run the characterization test, then the full suite**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k phase_extraction_characterization -v`
Expected: PASS.
Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add agent/orchestrator.py
git commit -m "refactor(orchestrator): extract _run_cve_analyst from run() (Part 1, phase 4/6)

Pure move, phase-flip inlined. No behavior change; characterization test
green.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 6: Extract `_run_auth_hunt`

**Files:**
- Modify: `agent/orchestrator.py` (new function above `def run(`; call site
  at `agent/orchestrator.py:1433-1503`)

**Interfaces:**
- Produces: `_run_auth_hunt(apex: "Apex", apex_host: str, in_scope:
  list[str], gate: ScopeGate, auth_transport: str, max_hunts: int | None,
  strategist, provider, pick, elog: "EventLog", mem_drain) -> None`. Mutates
  `apex` (authed surface merged, per-item test marks, candidates recorded)
  and drains `mem_drain` — same as today.

**Note on `_set_phase`:** called inside the `if "auth_hunt" in phases:` guard
(line 1434) — same inline-body substitution. The `strategist.distill(...)`
call at lines 1505-1507 and everything from `apex.rollup()` (line 1509)
onward runs UNCONDITIONALLY regardless of whether `auth_hunt` was in
`phases` — it is NOT part of this extraction; leave it in `run()` exactly
where it is, immediately after the new function's call site.

- [ ] **Step 1: Add the new function**

Add above `def run(` (after `_run_cve_analyst`) — this is the exact content
of `agent/orchestrator.py:1434-1503` moved verbatim:

```python
def _run_auth_hunt(apex: "Apex", apex_host: str, in_scope: list[str],
                   gate: ScopeGate, auth_transport: str, max_hunts: int | None,
                   strategist, provider, pick, elog: "EventLog", mem_drain) -> None:
    """auth_hunt (SP3 §4.8): authenticated, multi-account testing.
    Precondition-gated — a logged no-op when no live AuthContext exists.
    Extracted verbatim (Part 1 phase-extraction, 2026-08-29)."""
    old = apex.state.get("phase")
    apex.set_phase("auth_hunt")
    elog.note_position(phase="auth_hunt")
    elog.emit("phase_change", phase="auth_hunt", detail={"old": old, "new": "auth_hunt"})

    ctx_names = session_mod.list_sessions(apex.dir)
    transport = auth_transport
    capture_factory = crawl_mod.live_capture_factory(
        apex_host, apex.dir, in_scope, gate.allows)
    try:
        if transport == "browser" and ctx_names:
            send_fn = build_auth_send_fn(apex.dir, ctx_names, capture_factory)
            live_ctxs = _auth_live_contexts(apex.dir, ctx_names, send_fn=send_fn)
        else:
            send_fn = replay_mod.build_send_fn()
            live_ctxs = _auth_live_contexts(apex.dir, ctx_names) if ctx_names else []
        if not live_ctxs:
            print("orchestrator: auth_hunt — no live AuthContext (register + assisted-"
                  "capture users via the dashboard); phase is a no-op.")
            elog.emit("auth_hunt_skipped", phase="auth_hunt",
                      detail={"registered": len(ctx_names), "live": 0,
                              "transport": transport})
        else:
            def _capture_fn(host, *, contexts):
                crawl_mod.capture_contexts(
                    host, apex_dir=apex.dir, in_scope_fn=gate.allows,
                    contexts=contexts, driver_factory=capture_factory)
                return {c: {"endpoints": crawl_mod.instances_to_endpoints(
                    crawl_mod.load_instances(apex.dir, c))} for c in contexts}

            auth_budget = compute_auth_hunt_budget(max_hunts, len(live_ctxs))
            a_hunts = 0
            for sub in apex.state["subdomains"]:
                if sub.get("variant_of") or a_hunts >= auth_budget:
                    continue
                sd = apex.subdomain(sub["host"])
                elog.note_position(host=sub["host"])
                auth_hunt_mod.retag_needs_session(sd)
                try:
                    authed = auth_hunt_mod.build_authed_surface(
                        sub["host"], apex_dir=apex.dir, scope_gate=gate,
                        send_fn=send_fn, live_ctxs=live_ctxs,
                        capture_fn=_capture_fn, sweep_fn=replay_mod.sweep)
                except Exception as exc:
                    print(f"auth_hunt {sub['host']}: assembly failed ({exc!r}); skipped")
                    authed = []
                auth_hunt_mod.merge_authed_surface(sd, authed)
                worklist = [it for it in sd.state.get("surface", [])
                            if it.get("auth_level") == "authed"
                            and not sd.is_tested(_authed_key(it))]
                for item in worklist:
                    if a_hunts >= auth_budget:
                        break
                    a_hunts += 1
                    hres = run_agent(
                        "auth_hunt",
                        _auth_hunt_body(item, live_ctxs,
                                        briefing=(strategist.current_briefing()
                                                  if strategist else "")),
                        in_scope,
                        provider=provider, model=pick("hunt", case=item.get("case")),
                        vuln_class=item.get("vuln_class"), tools_on=True)
                    sd.mark_tested(_authed_key(item))
                    _record_auth_candidates(sd, sub["host"], item, hres, gate, elog)
                    mem_drain.drain()
                sd.save()
            elog.emit("auth_hunt_done", phase="auth_hunt",
                      detail={"live_contexts": live_ctxs, "hunts": a_hunts,
                              "budget": auth_budget, "transport": transport})
    finally:
        if hasattr(capture_factory, "close_all"):
            capture_factory.close_all()
```

- [ ] **Step 2: Replace the call site**

Replace lines 1433-1503 in `run()` with:

```python
    if "auth_hunt" in phases:
        _run_auth_hunt(apex, apex_host, in_scope, gate, auth_transport,
                       max_hunts, strategist, provider, pick, elog, mem_drain)
```

Leave lines 1505-1533 (`strategist.distill(...)` through `return apex`)
untouched, immediately following this call.

- [ ] **Step 3: Run the characterization test, then the full suite**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k phase_extraction_characterization -v`
Expected: PASS.
Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add agent/orchestrator.py
git commit -m "refactor(orchestrator): extract _run_auth_hunt from run() (Part 1, phase 5/6)

Pure move, phase-flip inlined. strategist.distill()/apex.rollup()/return
apex stay in run() unconditionally, as before. No behavior change;
characterization test green.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 7: Extract `_run_report`

**Files:**
- Modify: `agent/orchestrator.py` (new function above `def run(`; call site
  at `agent/orchestrator.py:1511-1528`)

**Interfaces:**
- Produces: `_run_report(apex: "Apex", in_scope: list[str], provider,
  pick) -> None`. Writes `apex.dir / "report.md"` — same as today.

**Note on `_set_phase`:** called inside the `if "report" in phases:` guard
(line 1512) — same inline-body substitution. `apex.save()`,
`elog.stop_heartbeat()`, the `session_end` emit, and `return apex` (lines
1529-1533) run UNCONDITIONALLY after this block — NOT part of the
extraction, leave them in `run()` immediately after the new call site.

- [ ] **Step 1: Add the new function**

Add above `def run(` (after `_run_auth_hunt`):

```python
def _run_report(apex: "Apex", in_scope: list[str], provider, pick) -> None:
    """report: write the submission report from confirmed findings, or the
    deterministic fallback when there are none. Extracted verbatim (Part 1
    phase-extraction, 2026-08-29)."""
    old = apex.state.get("phase")
    apex.set_phase("report")
    # elog.note_position/emit intentionally NOT duplicated here — run() already
    # calls elog.note_position(host=None) immediately before this block (line
    # 1510, unconditional, precedes the "report" in phases guard) and this
    # function has no elog param; only apex.set_phase moves phases forward.
    if not apex.state.get("confirmed"):
        (apex.dir / "report.md").write_text(
            _fallback_report(apex.state), encoding="utf-8")
    else:
        rres = run_agent("report", f"Write a report for: {apex.state['confirmed']}",
                         in_scope, provider=provider, model=pick("report"),
                         thinking=think("report"))
        (apex.dir / "report.md").write_text(
            rres["raw"] or _fallback_report(apex.state), encoding="utf-8")
```

**Important — this is the one phase where `elog.emit("phase_change", ...)`
must NOT be inlined the same way as Tasks 3-6.** Reading `run()` around line
1509-1512 shows `elog.note_position(host=None)` already runs unconditionally
right before the `if "report" in phases:` guard, but the `phase_change` event
itself, in the original code, comes from `_set_phase("report")` being called
INSIDE the guard (same pattern as the other five). To keep the
characterization test's `phase_changes == [..., "report"]` assertion true,
add the emit back in explicitly — take an `elog` param after all:

```python
def _run_report(apex: "Apex", in_scope: list[str], provider, pick, elog: "EventLog") -> None:
    old = apex.state.get("phase")
    apex.set_phase("report")
    elog.note_position(phase="report")
    elog.emit("phase_change", phase="report", detail={"old": old, "new": "report"})
    if not apex.state.get("confirmed"):
        (apex.dir / "report.md").write_text(
            _fallback_report(apex.state), encoding="utf-8")
    else:
        rres = run_agent("report", f"Write a report for: {apex.state['confirmed']}",
                         in_scope, provider=provider, model=pick("report"),
                         thinking=think("report"))
        (apex.dir / "report.md").write_text(
            rres["raw"] or _fallback_report(apex.state), encoding="utf-8")
```

Use this second version (with `elog`) — discard the first.

- [ ] **Step 2: Replace the call site**

Replace lines 1511-1528 in `run()` with:

```python
    if "report" in phases:
        _run_report(apex, in_scope, provider, pick, elog)
```

Leave lines 1529-1533 (`apex.save()` through `return apex`) untouched.

- [ ] **Step 3: Run the characterization test, then the full suite**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k phase_extraction_characterization -v`
Expected: PASS.
Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add agent/orchestrator.py
git commit -m "refactor(orchestrator): extract _run_report from run() (Part 1, phase 6/6)

Pure move, phase-flip inlined with elog explicitly threaded (the only one of
the six where note_position/emit needed restoring rather than reusing an
already-unconditional call). No behavior change; characterization test green.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 8: Full-suite regression gate + close-out

**Files:** none (verification only).

- [ ] **Step 1: Full suite, twice**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS, all green.
Run: `python3 -m pytest agent/tests/test_orchestrator.py -k phase_extraction_characterization -v`
Expected: PASS (final confirmation after all six extractions).

- [ ] **Step 2: Confirm `run()` shrank to a thin dispatcher**

Run: `grep -n '^def run(' -A 5 agent/orchestrator.py` and manually skim
`run()` top-to-bottom — every one of the six extracted blocks should now be
a single `if "<phase>" in phases: _run_<phase>(...)` call (recon keeps its
unconditional `_set_phase("recon")` line before the guard, per Task 2).
`hunt` and the per-candidate `validate` calls remain inline, unchanged, per
the Scope Note.

- [ ] **Step 3: Confirm no unrelated strays were committed**

Run: `git log --oneline main..HEAD` (expect exactly 7 commits: the Task 1
characterization test + 6 extraction commits) and `git show --stat <sha>`
for each (expect only `agent/orchestrator.py` and, for Task 1,
`agent/tests/test_orchestrator.py`).

- [ ] **Step 4: Hand off**

Part 1 complete. `hunt`/`validate` extraction (the higher-risk remainder of
spec Component 1) and spec Components 2-5 (the `phases` MCP server, the
`directives.py` type field, the `run_pipeline` convenience tool) are a
follow-up plan, written once this one is merged to `main`.

---

## Self-Review

**Spec coverage:** 6 of Component 1's 8 phases fully covered
(recon/fingerprint/triage/cve_analyst/auth_hunt/report), each with a task,
real line numbers, real code, and a shared regression gate (Task 1). `hunt`
and `validate` are explicitly scoped OUT (Scope Note) rather than silently
dropped — the follow-up plan is named as the next step, not left implicit. ✅

**Placeholder scan:** every task's code block is the actual current content
of the named line range, not a description of it — verified against a fresh
read of `agent/orchestrator.py` on 2026-08-29 (lines 657-771, 777-913,
917-945, 1420-1533 read directly, not reconstructed from memory). The one
genuine judgment call (Task 7's `elog` threading) is resolved explicitly
in-task, not deferred as a TBD. ✅

**Type consistency:** every new function's parameter list matches exactly
what its body uses (cross-checked against the original block's free
variables) and matches the call site's argument list one-for-one in Tasks
2-7. `pick` and `elog` appear with identical meaning (the `run()` closure and
`EventLog` instance, respectively) in every task that uses them. ✅

**Ordering:** each task is independent of the others (touches only its own
line range) except that all six read/modify the same file
(`agent/orchestrator.py`) sequentially — tasks are ordered by their
appearance in `run()` top-to-bottom (Task 2 recon → Task 7 report) purely for
reviewer convenience; a different order would work identically. Task 1 must
run first (it is the regression gate every other task re-runs); Task 8 must
run last. ✅

## Execution Handoff

**Plan complete and saved to `docs/superpowers/plans/2026-08-29-phase-extraction-part1.md`. Two execution options:**

**1. Subagent-Driven (recommended)** — fresh subagent per task, two-stage review between tasks, fast iteration.

**2. Inline Execution** — batch execution in this session with checkpoints via executing-plans.

**Which approach?**
