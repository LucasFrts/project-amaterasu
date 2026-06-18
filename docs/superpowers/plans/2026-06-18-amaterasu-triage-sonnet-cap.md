# Triage Sonnet Cap Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cap the number of hosts that get the sonnet model during the triage phase to `TRIAGE_SONNET_CAP` (10), ranked by deterministic-signal confidence; the rest get haiku, so a wide-scope run with many hosts doesn't burn the whole sonnet budget on triage.

**Architecture:** Before the existing per-host triage loop in `orchestrator.py` runs, compute a confidence score per eligible host (max confidence from `triage_mod.deterministic_signals(fp)`, which the loop already implicitly recomputes inside `run_triage` — this is the same pure, no-I/O computation, just hoisted up front). Sort hosts by that score descending, take the top `TRIAGE_SONNET_CAP` as the sonnet set, and pick `MODEL_MID` or `MODEL_CHEAP` per host accordingly when no global `--model` override is set.

**Tech Stack:** Python 3, pytest. No new dependencies.

## Global Constraints

- Cap value is a fixed constant (`TRIAGE_SONNET_CAP = 10`) in `agent/config.py` — no new CLI flag (per spec decision).
- The global `--model` CLI override (the `model` param threaded through `run()`'s `pick()` closure) must still force one model on every phase, including triage — the cap logic only applies when no override is set.
- No new LLM calls, no new phase, no change to `hunt`/`validate`/`report` model selection.
- Spec: `docs/superpowers/specs/2026-06-18-amaterasu-triage-sonnet-cap-design.md`.

---

### Task 1: Sonnet/haiku split in the triage phase, ranked by deterministic confidence

**Files:**
- Modify: `agent/config.py` (add `TRIAGE_SONNET_CAP` constant near `PHASE_MODELS`, ~line 33)
- Modify: `agent/orchestrator.py:16-19` (import block), `agent/orchestrator.py:154-166` (triage loop)
- Test: `agent/tests/test_orchestrator.py` (new test function)

**Interfaces:**
- Consumes: `triage_mod.deterministic_signals(fp: dict) -> list[dict]` (already public, `agent/triage.py:9-11`); `apex.state["subdomains"]` (list of `{"host": str, ...}`); `apex.subdomain(host).state.get("fingerprint")` (dict or absent); `FakeProvider` from `agent/provider.py` (records `.models: list[str]` in call order).
- Produces: no new public interface — this task only changes which `model` string is passed into the existing `triage_mod.run_triage(..., model=...)` call per host.

- [ ] **Step 1: Write the failing test**

Add to `agent/tests/test_orchestrator.py` (add `from amaterasu.agent.config import MODEL_CHEAP, MODEL_MID` to the top imports, alongside the existing `from amaterasu.agent.orchestrator import run` and `from amaterasu.agent.provider import FakeProvider`):

```python
def test_triage_caps_sonnet_to_top_n_by_deterministic_confidence(tmp_path):
    from amaterasu.agent.blackboard import Apex

    def _fp(tech=None, cve=None, client_tech=None):
        return {"server": {"tech": tech or ["none"], "cve": cve or []},
                "client": {"frameworks": [{"name": t} for t in (client_tech or [])]},
                "js": {}}

    # 12 hosts, interleaved so original list order != confidence order — this
    # proves the cap is confidence-ranked, not just "first 10 in the list".
    hosts_fp = [
        ("h0", _fp()),                            # confidence 0
        ("h1", _fp(cve=["CVE-2024-1"])),          # confidence 0.8
        ("h2", _fp()),                             # 0
        ("h3", _fp(tech=["graphql"])),             # 0.7
        ("h4", _fp()),                             # 0
        ("h5", _fp(tech=["oauth"])),               # 0.6
        ("h6", _fp()),                             # 0
        ("h7", _fp(tech=["wordpress"])),           # 0.5
        ("h8", _fp()),                             # 0
        ("h9", _fp(tech=["nginx"])),                # 0.4
        ("h10", _fp(client_tech=["react"])),        # 0.3
        ("h11", _fp()),                              # 0
    ]
    apex = Apex(tmp_path / "t.com")
    for host, fp in hosts_fp:
        apex.add_subdomain(host, live=True, tech=[], tier="core")
        apex.subdomain(host).set_fingerprint(fp)

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0)

    # the 6 nonzero-confidence hosts always make the cut (cap=10); the
    # remaining 4 slots go to the zero-confidence hosts in original order
    # (h0, h2, h4, h6) — h8 and h11 are excluded even though h8 comes before
    # h9/h10 in the list, proving the split is confidence-ranked.
    sonnet_hosts = {"h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7", "h9", "h10"}
    haiku_hosts = {"h8", "h11"}
    by_host = dict(zip([h for h, _ in hosts_fp], provider.models))
    for host in sonnet_hosts:
        assert by_host[host] == MODEL_MID, f"{host}: {by_host[host]}"
    for host in haiku_hosts:
        assert by_host[host] == MODEL_CHEAP, f"{host}: {by_host[host]}"


def test_triage_all_sonnet_when_host_count_at_or_below_cap(tmp_path):
    from amaterasu.agent.blackboard import Apex

    apex = Apex(tmp_path / "t.com")
    for i in range(10):
        host = f"h{i}"
        apex.add_subdomain(host, live=True, tech=[], tier="core")
        apex.subdomain(host).set_fingerprint(
            {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0)

    assert provider.models == [MODEL_MID] * 10


def test_triage_global_model_override_skips_the_cap(tmp_path):
    from amaterasu.agent.blackboard import Apex

    apex = Apex(tmp_path / "t.com")
    for i in range(12):
        host = f"h{i}"
        apex.add_subdomain(host, live=True, tech=[], tier="core")
        apex.subdomain(host).set_fingerprint(
            {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0, model="claude-opus-4-8")

    assert provider.models == ["claude-opus-4-8"] * 12
```

- [ ] **Step 2: Run tests to verify they fail**

Run (from the parent directory of this repo — the import root):
```bash
cd .. && python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k triage_caps_sonnet -v
```
Expected: FAIL — `KeyError` on `by_host[host]` or an `AssertionError` because every host currently gets `MODEL_MID` (no cap logic exists yet), so the haiku-hosts assertions fail.

```bash
cd .. && python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k "triage_all_sonnet or triage_global_model_override" -v
```
Expected: PASS already (these two describe current behavior — `<=cap` all-sonnet, and override-forces-one-model — and should keep passing after the change; run them now to confirm the baseline, not to find a failure).

- [ ] **Step 3: Add the `TRIAGE_SONNET_CAP` constant**

In `agent/config.py`, change:
```python
PHASE_MODELS  = {"triage": MODEL_MID, "validate": MODEL_MID, "report": MODEL_CHEAP}
```
to:
```python
PHASE_MODELS  = {"triage": MODEL_MID, "validate": MODEL_MID, "report": MODEL_CHEAP}
TRIAGE_SONNET_CAP = 10           # triage: only the top-N hosts by deterministic-
                                  # signal confidence get sonnet; the rest get haiku
```

- [ ] **Step 4: Update the orchestrator import block**

In `agent/orchestrator.py`, change (lines 16-19):
```python
from amaterasu.agent.config import (IMPACT_CLASSES, MAX_HUNTS, MODEL_HEAVY,
                                     PHASES, SPECIALIZED_PER_HOST, TARGETS_DIR,
                                     model_for)
```
to:
```python
from amaterasu.agent.config import (IMPACT_CLASSES, MAX_HUNTS, MODEL_CHEAP,
                                     MODEL_HEAVY, MODEL_MID, PHASES,
                                     SPECIALIZED_PER_HOST, TARGETS_DIR,
                                     TRIAGE_SONNET_CAP, model_for)
```

- [ ] **Step 5: Replace the triage loop**

In `agent/orchestrator.py`, change (lines 154-166):
```python
    # triage: deterministic signals + fast analyst agent -> suspected classes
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
to:
```python
    # triage: deterministic signals + fast analyst agent -> suspected classes.
    # On runs with many hosts, only the top TRIAGE_SONNET_CAP by deterministic
    # signal confidence get the sonnet agent; the rest get haiku, so triage
    # can't burn the whole phase budget on a wide-scope program.
    if "triage" in phases:
        apex.set_phase("triage")
        eligible = [sub for sub in apex.state["subdomains"]
                    if apex.subdomain(sub["host"]).state.get("fingerprint")]

        def _triage_score(sub):
            fp = apex.subdomain(sub["host"]).state.get("fingerprint", {})
            det = triage_mod.deterministic_signals(fp)
            return max((s.get("confidence", 0) for s in det), default=0)

        ranked = sorted(eligible, key=_triage_score, reverse=True)
        sonnet_hosts = {s["host"] for s in ranked[:TRIAGE_SONNET_CAP]}

        for sub in apex.state["subdomains"]:
            sd = apex.subdomain(sub["host"])
            if not sd.state.get("fingerprint"):
                continue   # no signal yet — host not fingerprinted this run (tier filter)
            triage_model = pick("triage") if model else (
                MODEL_MID if sub["host"] in sonnet_hosts else MODEL_CHEAP)
            suspected = triage_mod.run_triage(sub["host"], sd.state.get("fingerprint", {}),
                                              in_scope=in_scope, provider=provider,
                                              model=triage_model)
            sd.set_suspected(suspected)
            print(f"triage {sub['host']}: model={triage_model} suspected="
                  f"{[(s['vuln_class'], s['confidence']) for s in suspected]}")
```

- [ ] **Step 6: Run the new tests to verify they pass**

```bash
cd .. && python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k triage -v
```
Expected: PASS — all of `test_triage_caps_sonnet_to_top_n_by_deterministic_confidence`, `test_triage_all_sonnet_when_host_count_at_or_below_cap`, `test_triage_global_model_override_skips_the_cap`.

- [ ] **Step 7: Run the full agent test suite to check for regressions**

```bash
cd .. && python3 -m pytest amaterasu/agent/tests -v
```
Expected: PASS — no test outside `test_orchestrator.py` references the triage model selection, so nothing else should change behavior. In particular `test_run_mock_end_to_end` (only 1 host) and `test_pending_internal_notice_*` (no `phases=["triage"]` calls, or hosts without fingerprints) must still pass unchanged.

- [ ] **Step 8: Commit**

```bash
git add agent/config.py agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "$(cat <<'EOF'
feat(amaterasu): cap triage to sonnet for top-10 hosts by confidence, haiku for the rest

EOF
)"
```

---

## Self-Review Notes

- **Spec coverage:** `TRIAGE_SONNET_CAP` constant (Step 3) ✓; confidence-ranked top-N selection (Step 5) ✓; `<=cap` all-sonnet preserved (test 2) ✓; `--model` override bypasses the cap (test 3) ✓; no new CLI flag, no new phase (nothing added) ✓.
- **Placeholder scan:** none — every step has literal before/after code.
- **Type consistency:** `_triage_score` returns `float`/`int` matching `deterministic_signals()`'s `confidence` field (already `round(float(...), 2)` per `triage.py:24`); `sonnet_hosts` is a `set[str]` of `sub["host"]` matching the `str` type used everywhere else for host keys; `MODEL_MID`/`MODEL_CHEAP` are the same string constants already imported and used by `model_for()` in `config.py`.
