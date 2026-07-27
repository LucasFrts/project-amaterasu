# Recon Checklist Pivot — Part 1+2 (Telemetry Fix + Missing-Tool Registration) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the silent `tool_frequency` telemetry bug, and register the recon-checklist tools that are missing from the arsenal so they become callable via the existing `runner_fn(tool, target)` interface.

**Architecture:** No new modules. `agent/cost_report.py` gets a one-line event-type fix. `arsenal/tools.yaml` gets new entries following the existing schema (`arsenal/registry.py:validate_registry`); each entry is immediately runnable through the existing `arsenal.runner.run_tool` → scope-gate → egress path with zero pipeline changes. Wiring these tools into an actual recon stage (the "who calls them and when" decision) is out of scope here — that is Part 3/4 of `docs/superpowers/specs/2026-07-27-recon-checklist-hackbot-design.md`, which needs its own plan.

**Tech Stack:** Python 3.10, pytest, PyYAML (`arsenal/tools.yaml` schema).

## Global Constraints

- Every new registry entry MUST satisfy `arsenal/registry.py:validate_registry` — required fields `name, category, engine, invoke, safety, output`, required usage fields `when_to_use, what_for, avoid_when` (non-empty), `safety` in `{"passive", "active", "exploit"}`, and if `target_arg` is set, `invoke` must contain the literal `{target}` placeholder.
- `scope_required: true` on every new entry — these all run against a live target and must be scope-gated (matches every existing web-facing entry in the file).
- `requires_confirmation: false` for all of these (none are exploit-tier per `arsenal/candidates.py:infer_safety` — enum/crawl/screenshot tools are `passive`/`active`, not `exploit`).
- Do NOT wire any new tool into `recon.py`/`fingerprint.py` in this plan — that caller-side decision belongs to the Part 3 recon-strategist stage catalog (separate plan). This plan only makes tools *callable*, not *called*.
- `gf` and `trufflehog` are explicitly OUT of scope for this plan: both operate on a URL/file corpus via stdin or a local path, not a single `{target}` URL — they don't fit `arsenal/runner.py:build_command`'s single-target substitution model and need a wrapper script first. Same for the apex-discovery helpers (ASN lookup, reverse whois, favicon hashing) — no clean CLI-single-target equivalent exists in the container; they need bespoke scripts. Track both as a follow-up, do not attempt them here.

---

### Task 1: `cost_report.py` must aggregate both `tool_call` (MCP) and `tool_run` (arsenal CLI) events

**Files:**
- Modify: `agent/cost_report.py:19-30`
- Modify (add a second fixture case): `agent/tests/test_cost_report.py`

**Interfaces:**
- Consumes: nothing new — `analyze_run(events: list[dict]) -> dict` signature is unchanged.
- Produces: `analyze_run(...)["tool_frequency"]` now aggregates BOTH event
  types into the same dict: `"tool_call"` (emitted by
  `agent/deepseek/tools.py:141` for LLM-driven MCP tool dispatch — already
  correct today) and `"tool_run"` (emitted by `agent/orchestrator.py:492` for
  deterministic arsenal CLI tool dispatch — currently silently dropped).

**Context:** Do not treat this as a rename. `agent/deepseek/tools.py` already
emits `"tool_call"` on `main` and `cost_report.py` already counts it
correctly for MCP tool calls (rag_search, replay, memory). The gap is that
`agent/orchestrator.py`'s separate `"tool_run"` events (subfinder, httpx-fp,
nuclei, katana, gau, ffuf, fetch, leaklens — every arsenal CLI tool) were
never matched at all, so `tool_frequency` has been missing that half of tool
usage in every cost report. Fix by matching both types, not by swapping one
for the other.

- [ ] **Step 1: Add a `tool_run` case to the test fixture, alongside the existing `tool_call` cases (TDD: prove the gap without regressing the existing MCP case)**

In `agent/tests/test_cost_report.py`, add two new entries to the `EVENTS` list (keep the existing `"tool_call"` entries for `"shell"` unchanged — they must keep passing), so the full list reads:

```python
EVENTS = [
    {"type": "llm_call", "phase": "hunt", "host": "a.x", "detail": {"cost_usd": 0.02, "input_tokens": 100, "output_tokens": 50, "num_turns": 6}},
    {"type": "llm_call", "phase": "triage", "host": "b.x", "detail": {"cost_usd": 0.01, "input_tokens": 40, "output_tokens": 10, "num_turns": 2}},
    {"type": "tool_call", "phase": "hunt", "host": "a.x", "detail": {"tool": "shell", "ok": True, "duration_ms": 120}},
    {"type": "tool_call", "phase": "hunt", "host": "a.x", "detail": {"tool": "shell", "ok": True, "duration_ms": 80}},
    {"type": "tool_run", "phase": "recon", "host": "a.x", "detail": {"tool": "subfinder", "duration_ms": 300}},
    {"type": "tool_run", "phase": "recon", "host": "a.x", "detail": {"tool": "subfinder", "duration_ms": 250}},
    {"type": "loop_detected", "phase": "hunt", "host": "a.x", "detail": {"reason": "consecutive_no_progress", "consecutive": 5}},
    {"type": "phase_change", "detail": {"new": "hunt"}},
    {"type": "phase_change", "detail": {"new": "hunt"}},
]
```

Add a new assertion in `test_analyze_run_aggregates` (below the existing `r["tool_frequency"]["shell"]` assertions):

```python
    assert r["tool_frequency"]["subfinder"]["count"] == 2
    assert r["tool_frequency"]["subfinder"]["duration_ms"] == 550
```

- [ ] **Step 2: Run the test to verify it now fails**

Run: `python3 -m pytest agent/tests/test_cost_report.py -v`
Expected: FAIL — `assert r["tool_frequency"]["subfinder"]["count"] == 2` raises `KeyError: 'subfinder'` (`analyze_run` still only matches `"tool_call"`, so the two new `"tool_run"` events are dropped). The pre-existing `"shell"` assertions still pass — confirms the MCP path isn't broken, only the CLI path is missing.

- [ ] **Step 3: Fix the production code**

In `agent/cost_report.py`, change line 30 from:

```python
        elif t == "tool_call":
```

to:

```python
        elif t in ("tool_call", "tool_run"):
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_cost_report.py -v`
Expected: PASS — both the pre-existing `"shell"` (`tool_call`) assertions and the new `"subfinder"` (`tool_run`) assertions pass.

- [ ] **Step 5: Run the full agent test suite to confirm nothing else assumed only one event type**

Run: `python3 -m pytest agent/tests -k cost_report -v`
Expected: all cost_report tests PASS (`test_cost_report.py`, `test_cost_report_verdicts.py`)

- [ ] **Step 6: Commit**

```bash
git add agent/cost_report.py agent/tests/test_cost_report.py
git commit -m "fix(telemetry): cost_report aggregates tool_run alongside tool_call

tool_frequency counted MCP tool dispatch (\"tool_call\", agent/deepseek/tools.py)
but silently dropped every arsenal CLI tool run (\"tool_run\", emitted by
agent/orchestrator.py:492 for subfinder/httpx-fp/nuclei/katana/gau/ffuf/
fetch/leaklens) — half of all tool usage was invisible in every cost
report. Both event types carry a correct detail payload already; this
aggregates both instead of matching only one."
```

---

### Task 2: Register `assetfinder` and `findomain` (passive subdomain enum)

**Files:**
- Modify: `arsenal/tools.yaml` (append after the `subfinder` entry, ~line 30, to keep enum tools grouped)
- Test: `arsenal/tests/test_registry.py`

**Interfaces:**
- Consumes: `arsenal.registry.load_registry()`, `index_by_name()`, `validate_registry()` — all pre-existing, unchanged signatures.
- Produces: `"assetfinder"` and `"findomain"` become valid keys in `index_by_name(load_registry())`, callable via `runner_fn("assetfinder", target)` / `runner_fn("findomain", target)` once a caller exists (Part 3, not this plan).

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_registry.py`:

```python
def test_assetfinder_and_findomain_registered():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "assetfinder" in idx
    assert "{target}" in idx["assetfinder"]["invoke"]
    assert idx["assetfinder"]["safety"] == "passive"
    assert "findomain" in idx
    assert "{target}" in idx["findomain"]["invoke"]
    assert idx["findomain"]["safety"] == "passive"
    assert validate_registry(tools) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_assetfinder_and_findomain_registered -v`
Expected: FAIL — `assert "assetfinder" in idx` raises `AssertionError` (not in registry yet).

- [ ] **Step 3: Add the registry entries**

In `arsenal/tools.yaml`, insert immediately after the `subfinder` entry (after its `avoid_when` line, before the next `- name:` entry):

```yaml
  - name: assetfinder
    category: recon
    engine: kali
    invoke: "assetfinder --subs-only {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: lines
    requires_confirmation: false
    when_to_use: "Alongside subfinder on a new apex domain — a second passive source (certificate transparency + a different provider mix) that subfinder alone sometimes misses."
    what_for: "Extra in-scope subdomains recon would otherwise never see, at zero active-scan risk."
    avoid_when: "Provider coverage overlaps heavily with subfinder — don't rely on it as your only enum source."

  - name: findomain
    category: recon
    engine: kali
    invoke: "findomain --quiet -t {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: lines
    requires_confirmation: false
    when_to_use: "Third passive enum pass on a new apex domain, run alongside subfinder/assetfinder to widen source diversity (crt.sh, SecurityTrails-style scraping)."
    what_for: "Cross-source subdomain agreement — a host every passive source agrees on is a stronger seed for the active/brute-force stages that follow."
    avoid_when: "Same coverage class as subfinder/assetfinder — diminishing returns past 2-3 passive sources; don't run all of them on every host on a token/time budget."
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_assetfinder_and_findomain_registered -v`
Expected: PASS

- [ ] **Step 5: Run the full registry test file to confirm the whole registry still validates**

Run: `python3 -m pytest arsenal/tests/test_registry.py -v`
Expected: all PASS, including the existing `test_httpx_fp_registered_and_registry_valid` (proves the new entries didn't break overall registry validity).

- [ ] **Step 6: Commit**

```bash
git add arsenal/tools.yaml arsenal/tests/test_registry.py
git commit -m "feat(arsenal): register assetfinder + findomain passive subdomain enum

Recon checklist §2 gap: recon.py only ever calls subfinder for passive
enum. These are now callable via runner_fn(\"assetfinder\"/\"findomain\", target)
— wiring them into an actual recon stage is a separate follow-up."
```

---

### Task 3: Register `shuffledns` (active brute-force subdomain enum)

**Files:**
- Modify: `arsenal/tools.yaml` (append after `findomain`)
- Test: `arsenal/tests/test_registry.py`

**Interfaces:**
- Consumes: same registry helpers as Task 2.
- Produces: `"shuffledns"` valid key in the registry, `safety: active` (unlike Task 2's passive tools — it brute-forces DNS, so it is noisier and gets `active` like `naabu`/`ffuf`).

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_registry.py`:

```python
def test_shuffledns_registered_as_active():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "shuffledns" in idx
    assert "{target}" in idx["shuffledns"]["invoke"]
    assert idx["shuffledns"]["safety"] == "active"
    assert validate_registry(tools) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_shuffledns_registered_as_active -v`
Expected: FAIL — `"shuffledns" in idx` is `False`.

- [ ] **Step 3: Add the registry entry**

In `arsenal/tools.yaml`, insert after the `findomain` entry added in Task 2:

```yaml
  - name: shuffledns
    category: recon
    engine: kali
    invoke: "shuffledns -d {target} -w /root/wordlists/SecLists/Discovery/DNS/subdomains-top1million-5000.txt -r /root/wordlists/resolvers.txt -mode bruteforce -silent"
    target_arg: target
    scope_required: true
    safety: active
    output: lines
    requires_confirmation: false
    when_to_use: "After passive enum (subfinder/assetfinder/findomain) on a wildcard zone — brute-forces subdomains a passive source would never surface (internal/staging names)."
    what_for: "Non-indexed subdomains — staging/internal/dev hosts that never got a public DNS record anyone crawled."
    avoid_when: "Active DNS brute-force is noisy and slow; skip on a host that already has WAF/CDN blocking everything, or when passive sources already gave a wide surface."
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_shuffledns_registered_as_active -v`
Expected: PASS

- [ ] **Step 5: Run the full registry test file**

Run: `python3 -m pytest arsenal/tests/test_registry.py -v`
Expected: all PASS

- [ ] **Step 6: Commit**

```bash
git add arsenal/tools.yaml arsenal/tests/test_registry.py
git commit -m "feat(arsenal): register shuffledns active subdomain brute-force

Recon checklist §2 active-enum gap — closes the loop with the two passive
sources added in the prior commit. Registration only; not wired into a
recon stage yet."
```

---

### Task 4: Register `waybackurls` (historical URL enum)

**Files:**
- Modify: `arsenal/tools.yaml` (append after the `gau` entry, ~line 165, to keep the two historical-URL sources grouped)
- Test: `arsenal/tests/test_registry.py`

**Interfaces:**
- Consumes: same registry helpers.
- Produces: `"waybackurls"` valid key, `category: crawl` (matches `gau`'s category), `safety: passive`.

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_registry.py`:

```python
def test_waybackurls_registered():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "waybackurls" in idx
    assert "{target}" in idx["waybackurls"]["invoke"]
    assert idx["waybackurls"]["category"] == "crawl"
    assert idx["waybackurls"]["safety"] == "passive"
    assert validate_registry(tools) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_waybackurls_registered -v`
Expected: FAIL — `"waybackurls" in idx` is `False`.

- [ ] **Step 3: Add the registry entry**

In `arsenal/tools.yaml`, insert immediately after the `gau` entry's `avoid_when` line:

```yaml
  - name: waybackurls
    category: crawl
    engine: kali
    invoke: "waybackurls {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: lines
    requires_confirmation: false
    when_to_use: "Alongside gau on a live host — a second historical-URL source (Wayback Machine CDX API directly) that gau's own wayback provider sometimes under-returns."
    what_for: "Old/removed endpoints and parameters still reachable — frequent source of forgotten, unauthenticated functionality."
    avoid_when: "Overlaps heavily with gau's wayback provider — treat as a supplement, not a replacement."
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_waybackurls_registered -v`
Expected: PASS

- [ ] **Step 5: Run the full registry test file**

Run: `python3 -m pytest arsenal/tests/test_registry.py -v`
Expected: all PASS

- [ ] **Step 6: Commit**

```bash
git add arsenal/tools.yaml arsenal/tests/test_registry.py
git commit -m "feat(arsenal): register waybackurls historical URL enum

Recon checklist §5 gap — second historical-URL source alongside the
existing gau entry. Registration only."
```

---

### Task 5: Register `gobuster` and `dirsearch` (active content-discovery brute force)

**Files:**
- Modify: `arsenal/tools.yaml` (append after `ffuf`, ~line 179, to keep active content-discovery tools grouped)
- Test: `arsenal/tests/test_registry.py`

**Interfaces:**
- Consumes: same registry helpers.
- Produces: `"gobuster"` and `"dirsearch"` valid keys, `category: fuzz`, `safety: active` (same class as the existing `ffuf` entry).

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_registry.py`:

```python
def test_gobuster_and_dirsearch_registered():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "gobuster" in idx
    assert "{target}" in idx["gobuster"]["invoke"]
    assert idx["gobuster"]["safety"] == "active"
    assert "dirsearch" in idx
    assert "{target}" in idx["dirsearch"]["invoke"]
    assert idx["dirsearch"]["safety"] == "active"
    assert validate_registry(tools) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_gobuster_and_dirsearch_registered -v`
Expected: FAIL — `"gobuster" in idx` is `False`.

- [ ] **Step 3: Add the registry entries**

In `arsenal/tools.yaml`, find the next `- name:` line after `ffuf`'s `avoid_when` line (the `ffuf` entry has a trailing comment block about egress latency before that next entry starts) and insert the two new entries directly before it:

```yaml
  - name: gobuster
    category: fuzz
    engine: kali
    invoke: "gobuster dir -u {target} -w /root/wordlists/SecLists/Discovery/Web-Content/common.txt -q"
    target_arg: target
    scope_required: true
    safety: active
    output: lines
    requires_confirmation: false
    when_to_use: "When ffuf's quick wordlist found little but the app still looks server-rendered — a broader common-wordlist directory brute-force."
    what_for: "Hidden directories/files a shorter fuzz pass missed — admin paths, backup files, forgotten endpoints."
    avoid_when: "Same risk class as ffuf: noisy, rate-limit aware on WAF'd targets, confirm scope first."

  - name: dirsearch
    category: fuzz
    engine: kali
    invoke: "dirsearch -u {target} -e php,html,js,json,bak,zip -q"
    target_arg: target
    scope_required: true
    safety: active
    output: lines
    requires_confirmation: false
    when_to_use: "As a second content-discovery pass alongside gobuster/ffuf — its extension-aware brute force catches backup/config files (.bak, .zip, .json) the others' wordlists don't target."
    what_for: "Extension-specific forgotten files — config backups, exported data, debug dumps."
    avoid_when: "Overlaps with gobuster/ffuf; running all three on every host is redundant — pick one active brute-force pass unless the first found nothing."
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_gobuster_and_dirsearch_registered -v`
Expected: PASS

- [ ] **Step 5: Run the full registry test file**

Run: `python3 -m pytest arsenal/tests/test_registry.py -v`
Expected: all PASS

- [ ] **Step 6: Commit**

```bash
git add arsenal/tools.yaml arsenal/tests/test_registry.py
git commit -m "feat(arsenal): register gobuster + dirsearch content-discovery brute force

Recon checklist §5 gap. Registration only — a caller only ever reaches
for one of ffuf/gobuster/dirsearch per host once Part 3's recon-strategist
exists; this plan doesn't add that decision logic."
```

---

### Task 6: Register `gowitness` (visual recon / screenshots)

**Files:**
- Modify: `arsenal/tools.yaml` (append at end of file, after `origin-ip-unmask`)
- Test: `arsenal/tests/test_registry.py`

**Interfaces:**
- Consumes: same registry helpers.
- Produces: `"gowitness"` valid key, `category: recon`, `safety: passive`, `output: file` (it writes a screenshot file rather than emitting lines — matches the `output` field's role as documentation of what a caller should expect back, same pattern used for other file-producing entries).

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_registry.py`:

```python
def test_gowitness_registered():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "gowitness" in idx
    assert "{target}" in idx["gowitness"]["invoke"]
    assert idx["gowitness"]["safety"] == "passive"
    assert validate_registry(tools) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_gowitness_registered -v`
Expected: FAIL — `"gowitness" in idx` is `False`.

- [ ] **Step 3: Add the registry entry**

Append to the end of `arsenal/tools.yaml`, after the `origin-ip-unmask` entry's `avoid_when` line:

```yaml

  - name: gowitness
    category: recon
    engine: kali
    invoke: "gowitness scan single --url {target} --screenshot-path /workspace/evidence"
    target_arg: target
    scope_required: true
    safety: passive
    output: file
    requires_confirmation: false
    when_to_use: "On a validated live host to capture a visual snapshot — fast triage of what an app actually looks like across dozens of hosts without opening each one."
    what_for: "A screenshot evidencing the app's state at recon time (login pages, error pages, admin panels, default installs) — cheap visual triage and later PoC evidence."
    avoid_when: "Headless browser navigation still resolves DNS/sends a real request to the target — respect the same scope/egress rules as any other live probe."
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_gowitness_registered -v`
Expected: PASS

- [ ] **Step 5: Run the full registry test file, then the full arsenal suite**

Run: `python3 -m pytest arsenal/tests/test_registry.py -v`
Expected: all PASS

Run: `python3 -m pytest arsenal/tests -v`
Expected: all PASS (confirms nothing else in the arsenal package assumed a fixed tool count or fixed line numbers in `tools.yaml`)

- [ ] **Step 6: Commit**

```bash
git add arsenal/tools.yaml arsenal/tests/test_registry.py
git commit -m "feat(arsenal): register gowitness screenshot/visual recon

Recon checklist §3 visual-recon gap. Registration only."
```

---

## Final verification (run once, after Task 6)

- [ ] Run the full agent + arsenal suites together to confirm no cross-package regression:

Run: `python3 -m pytest agent/tests arsenal/tests -v`
Expected: all PASS

- [ ] Confirm the registry doctor check still runs cleanly against the updated file (even though the actual binaries' container availability isn't this plan's concern, the command itself must not crash on the new entries):

Run: `python3 -m amaterasu.arsenal.runner doctor 2>&1 | tail -20`
Expected: runs to completion and lists `assetfinder`, `findomain`, `shuffledns`, `waybackurls`, `gobuster`, `dirsearch`, `gowitness` among the checked tools (missing-binary warnings for any not installed in the current container are expected and fine — that's a separate `install_tools.sh` concern, not a registry defect).
