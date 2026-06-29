# Orchestrator + Arsenal Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close six post-audit gaps — recon egress gate, scaled/ranked hunt budget, Burp preflight message split, legacy-tool triage (surface 5 / prune 7), doctor binary-resolution + image tools, and three lint carries.

**Architecture:** Eight tasks. Tasks 1–6 are offline and fully unit-testable; Task 7 (Dockerfile tool installs) is live-gated on a docker build; Task 8 is whole-batch verification. Each task ends with an independently testable deliverable. Pure helpers (`compute_hunt_budget`, `burp_status`, `tool_binary`, `_host_signal_score`) carry the TDD; integration edits ride on them.

**Tech Stack:** Python 3 stdlib + pytest; `amaterasu.agent.{orchestrator,config,preflight,rank,triage}`; `amaterasu.arsenal.{runner,registry}`; `amaterasu.rag` ingest; YAML; Docker.

## Global Constraints

- **Tests run INSIDE the repo:** `python3 -m pytest agent/tests …` / `arsenal/tests …` (root `conftest.py` roots imports; no `PYTHONPATH`). Runtime `python3 -m amaterasu.…` runs from the PARENT dir.
- **Append-only on existing skills** — Task 4 only appends a `## Probe (A3 runner)` block; never edits existing sections.
- **Edit `arsenal/skills/<name>/SKILL.md`** (the `skills/<name>` are symlinks; RAG ingests `arsenal/skills`).
- **Fail-closed egress preserved** — Task 1 only *adds* a skip-when-down gate; never loosens dispatch.
- **`--max-hunts` explicit value is honored verbatim**; the scaled budget triggers only when it is unset (`None`).
- **Config values (verbatim):** `HUNT_PER_HOST = 2`, `HUNT_BUDGET_CAP = 40`, existing `MAX_HUNTS = 8`.
- **Prune-7 (verbatim):** `recon-engine`, `vuln-scanner`, `cve-scan`, `secrets-hunter`, `cicd-scanner`, `scope-aggregator`, `spray-orchestrator` — delete only the `tools.yaml` entries; their `dependencies/` scripts stay. All 7 pre-confirmed unreferenced.
- **Surface-5 home skills (verbatim):** `h1-idor-scanner`→`idor-hunting`, `h1-oauth-tester`→`oauth-saml-sso`, `h1-race`→`race-condition`, `zero-day-fuzzer`→`rce-injection`, `multipart-mutator`→`parameter-pollution`.

---

## File Structure

| File | Responsibility | Tasks |
|------|----------------|-------|
| `agent/orchestrator.py` | recon gate, host ordering, always-rank, budget threading | 1, 2 |
| `agent/config.py` | `HUNT_PER_HOST`, `HUNT_BUDGET_CAP`, `compute_hunt_budget` | 2 |
| `agent/preflight.py` | `burp_status` + cause-specific messages | 3 |
| `arsenal/skills/{idor-hunting,oauth-saml-sso,race-condition,rce-injection,parameter-pollution}/SKILL.md` | probe pointers | 4 |
| `arsenal/tools.yaml` | prune 7 entries | 4 |
| `arsenal/tests/test_arsenal_probes.py` | retire allowlist + 5 pointer asserts | 4, 6 |
| `arsenal/runner.py` | `tool_binary`, doctor fix, `_import_root` robustness | 5, 6 |
| `arsenal/docker/Dockerfile` | install 7 missing tools | 7 |
| `arsenal/tests/test_egress_wrapper.py` | import hoist | 6 |
| `agent/tests/test_*` | new unit tests | 1,2,3,5 |

---

## Task 1: Recon egress gate (§1)

**Files:**
- Modify: `agent/orchestrator.py` (the `if "recon" in phases:` block, ~line 171)
- Test: `agent/tests/test_orchestrator_egress.py` (extend)

**Interfaces:**
- Consumes: the existing `egress: str` param and `vpn_check_fn` callable on `run()`.
- Produces: recon dispatch is skipped (no hosts added) when `egress != "off"` and `vpn_check_fn()` is False.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_orchestrator_egress.py`:

```python
def test_recon_skipped_when_egress_down():
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider
    import tempfile, pathlib

    called = {"recon": False}
    def runner_fn(tool, target):
        called["recon"] = True
        class _R: stdout = ""
        return _R()

    with tempfile.TemporaryDirectory() as d:
        apex = run("acme.com", in_scope=["*.acme.com"], base=pathlib.Path(d),
                   provider=FakeProvider([]), runner_fn=runner_fn,
                   query_fn=lambda t: [], phases=["recon"], egress="proxy",
                   vpn_check_fn=lambda: False)
    assert called["recon"] is False           # recon never dispatched a tool
    assert apex.state["subdomains"] == []     # no hosts added
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator_egress.py -k recon_skipped -v`
Expected: FAIL — recon currently runs regardless of egress, so `called["recon"]` is True.

- [ ] **Step 3: Add the gate**

In `agent/orchestrator.py`, replace the recon block:

```python
    # recon: discover in-scope subdomains
    if "recon" in phases:
        hosts = recon_mod.discover(apex_host, gate, runner_fn=runner_fn, log=print)
```

with:

```python
    # recon: discover in-scope subdomains
    if "recon" in phases:
        if egress != "off" and not vpn_check_fn():
            # Egress pool down + host has no VPN. Fail closed: skip recon rather
            # than dispatch tools that would leak the bare real IP. No hosts exist
            # yet, so nothing to mark — just skip with a clear next step.
            print("orchestrator: egress down — recon skipped (fail-closed, no "
                  "bare-IP dispatch). Bring the pool up: arsenal/docker/egress-up.sh")
            hosts = []
        else:
            hosts = recon_mod.discover(apex_host, gate, runner_fn=runner_fn, log=print)
```

(The `for host, host_tier in hosts:` loop and the `if not hosts:` message below stay unchanged.)

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_orchestrator_egress.py -k recon_skipped -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator_egress.py
git commit -m "fix(agent): gate recon on egress readiness (fail-closed, no bare-IP dispatch)"
```

---

## Task 2: Scaled, always-ranked hunt budget (§2)

**Files:**
- Modify: `agent/config.py`, `agent/orchestrator.py`
- Test: `agent/tests/test_hunt_budget.py` (create)

**Interfaces:**
- Produces: `agent.config.compute_hunt_budget(explicit: int | None, live_hosts: int) -> int`; module-level `agent.orchestrator._host_signal_score(fp: dict) -> float`.
- Consumes: existing `rank_surface`, `triage_mod.deterministic_signals`, `MAX_HUNTS`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_hunt_budget.py`:

```python
from amaterasu.agent.config import compute_hunt_budget, MAX_HUNTS, HUNT_BUDGET_CAP


def test_explicit_max_hunts_is_honored_verbatim():
    assert compute_hunt_budget(3, 100) == 3
    assert compute_hunt_budget(99, 1) == 99


def test_unset_floors_at_max_hunts_for_small_programs():
    assert compute_hunt_budget(None, 0) == MAX_HUNTS
    assert compute_hunt_budget(None, 2) == MAX_HUNTS          # 2*2=4 < floor


def test_unset_scales_with_hosts():
    assert compute_hunt_budget(None, 10) == 20                # 10 * HUNT_PER_HOST(2)


def test_unset_clamps_at_cap():
    assert compute_hunt_budget(None, 1000) == HUNT_BUDGET_CAP


def test_host_signal_score_picks_max_confidence(monkeypatch):
    from amaterasu.agent import orchestrator
    monkeypatch.setattr(orchestrator.triage_mod, "deterministic_signals",
                        lambda fp: [{"confidence": 0.3}, {"confidence": 0.8}])
    assert orchestrator._host_signal_score({"any": "fp"}) == 0.8
    monkeypatch.setattr(orchestrator.triage_mod, "deterministic_signals", lambda fp: [])
    assert orchestrator._host_signal_score({}) == 0
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest agent/tests/test_hunt_budget.py -v`
Expected: FAIL — `compute_hunt_budget` and `_host_signal_score` don't exist.

- [ ] **Step 3: Add config constants + the budget helper**

In `agent/config.py`, near `MAX_HUNTS = 8`, add:

```python
HUNT_PER_HOST = 2               # unset --max-hunts: hunts allotted per live host
HUNT_BUDGET_CAP = 40            # …clamped here so a huge program can't run away
```

and at the bottom of the file add:

```python
def compute_hunt_budget(explicit, live_hosts: int) -> int:
    """Effective hunt budget. An explicit --max-hunts is honored verbatim;
    when unset (None) scale with program size, floored at MAX_HUNTS, capped."""
    from math import ceil
    if explicit is not None:
        return explicit
    return max(MAX_HUNTS, min(HUNT_BUDGET_CAP, ceil(live_hosts * HUNT_PER_HOST)))
```

- [ ] **Step 4: Add `_host_signal_score` and use it for host ordering + always-rank**

In `agent/orchestrator.py`, add a module-level helper (place it near the other module-level helpers, above `def run`):

```python
def _host_signal_score(fp: dict) -> float:
    """Max deterministic-signal confidence for a fingerprint (0 if none)."""
    det = triage_mod.deterministic_signals(fp or {})
    return max((s.get("confidence", 0) for s in det), default=0)
```

Replace the triage-phase nested `_triage_score` (the `def _triage_score(sub):` block, ~line 238) with a thin reuse:

```python
        def _triage_score(sub):
            return _host_signal_score(apex.subdomain(sub["host"]).state.get("fingerprint", {}))
```

In the hunt loop, replace the host iteration header (`for sub in apex.state["subdomains"]:`, ~line 292) with a best-first ordering:

```python
    for sub in sorted(apex.state["subdomains"],
                      key=lambda s: _host_signal_score(
                          apex.subdomain(s["host"]).state.get("fingerprint") or {}),
                      reverse=True):
```

And make the within-host worklist always ranked — replace:

```python
        if seeded:
            if "rank" in phases:
                seeded = rank_surface(seeded)
            worklist = cve_seeds + [{**s, "seed": None, "case": "seed"} for s in seeded]
```

with:

```python
        if seeded:
            seeded = rank_surface(seeded)   # always rank — budget is spent best-first
            worklist = cve_seeds + [{**s, "seed": None, "case": "seed"} for s in seeded]
```

- [ ] **Step 5: Thread the scaled budget**

In `agent/orchestrator.py`, change the `run` signature default `max_hunts: int = MAX_HUNTS` to `max_hunts: int | None = None`. Add the import at the top alongside the other config imports: `compute_hunt_budget`. Immediately before the hunt loop's `hunts = 0` line (~289), insert:

```python
    max_hunts = compute_hunt_budget(max_hunts, len(apex.state["subdomains"]))
```

In `main()` (`agent/orchestrator.py`), change the arg to a `None` default:

```python
    p.add_argument("--max-hunts", type=int, default=None,
                   help="hunt budget for the run. Unset = scale with live-host count "
                        "(floor MAX_HUNTS, cap HUNT_BUDGET_CAP). An explicit value is "
                        "honored verbatim.")
```

(The `run(... max_hunts=args.max_hunts ...)` call already passes it through — no change there.)

- [ ] **Step 6: Run the unit tests + orchestrator regression**

Run: `python3 -m pytest agent/tests/test_hunt_budget.py agent/tests/test_orchestrator.py agent/tests/test_orchestrator_phases.py -q`
Expected: PASS (new budget/score units + the phase machine still green with the new defaults).

- [ ] **Step 7: Commit**

```bash
git add agent/config.py agent/orchestrator.py agent/tests/test_hunt_budget.py
git commit -m "fix(agent): scale the hunt budget to program size + always rank hosts/worklist best-first"
```

---

## Task 3: Burp preflight message split (§3)

**Files:**
- Modify: `agent/preflight.py`
- Test: `agent/tests/test_preflight.py` (create)

**Interfaces:**
- Produces: `agent.preflight.burp_status(jar_set: bool, endpoint_up: bool) -> str` returning `"ok" | "no_jar" | "unreachable"`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_preflight.py`:

```python
import pytest
from amaterasu.agent.preflight import burp_status, preflight, PreflightAbort


def test_burp_status_three_cases():
    assert burp_status(jar_set=True, endpoint_up=True) == "ok"
    assert burp_status(jar_set=False, endpoint_up=True) == "no_jar"
    assert burp_status(jar_set=False, endpoint_up=False) == "no_jar"   # jar wins
    assert burp_status(jar_set=True, endpoint_up=False) == "unreachable"


def test_preflight_require_no_jar_message(monkeypatch):
    monkeypatch.delenv("BURP_MCP_JAR", raising=False)
    with pytest.raises(PreflightAbort) as e:
        preflight(burp_mode="require", burp_url="http://x:9876",
                  interactive=False, probe=lambda u: True)
    assert "BURP_MCP_JAR" in str(e.value)            # cause-specific: jar not set


def test_preflight_require_unreachable_message(monkeypatch):
    monkeypatch.setenv("BURP_MCP_JAR", "/x/burp.jar")
    with pytest.raises(PreflightAbort) as e:
        preflight(burp_mode="require", burp_url="http://x:9876",
                  interactive=False, probe=lambda u: False)
    assert "unreachable" in str(e.value).lower()     # cause-specific: endpoint down
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest agent/tests/test_preflight.py -v`
Expected: FAIL — `burp_status` doesn't exist; both require-paths currently emit the same generic message.

- [ ] **Step 3: Add `burp_status` and use cause-specific messages**

In `agent/preflight.py`, add after `burp_ready`:

```python
def burp_status(jar_set: bool, endpoint_up: bool) -> str:
    """Why Burp MCP is/ isn't usable: 'ok' | 'no_jar' | 'unreachable'."""
    if not jar_set:
        return "no_jar"
    if not endpoint_up:
        return "unreachable"
    return "ok"
```

Replace the `preflight` body from the `if burp_ready(...)` line through the `# Burp not reachable.` / require branch with status-driven messages:

```python
    import os
    status = burp_status(bool(os.environ.get("BURP_MCP_JAR")), probe(burp_url))
    if status == "ok":
        return {"burp": "on"}

    cause = ("Burp MCP jar not configured: set BURP_MCP_JAR (the "
             "`java -jar ${BURP_MCP_JAR}` bridge cannot start without it)."
             if status == "no_jar"
             else f"Burp MCP endpoint unreachable at {burp_url}.")

    if burp_mode == "require":
        raise PreflightAbort(f"Burp MCP required but unavailable. {cause} {_SETUP_HINT}")

    log_fn(f"WARNING: Burp MCP unavailable. {cause} {_SETUP_HINT}")
```

(Keep the interactive `input_fn` prompt block and the final `PreflightAbort` exactly as they are after this point.)

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_preflight.py -v`
Expected: PASS (3 cases + both require messages).

- [ ] **Step 5: Commit**

```bash
git add agent/preflight.py agent/tests/test_preflight.py
git commit -m "fix(agent): Burp preflight distinguishes 'jar not set' from 'endpoint unreachable'"
```

---

## Task 4: Legacy-tool triage — surface 5, prune 7, retire allowlist (§4)

**Files:**
- Modify: 5× `arsenal/skills/<skill>/SKILL.md`, `arsenal/tools.yaml`, `arsenal/tests/test_arsenal_probes.py`

**Interfaces:**
- Consumes: the drift-guard machinery in `test_arsenal_probes.py`.
- Produces: 5 surfaced probes; 7 pruned registry entries; no `LEGACY_UNSURFACED` allowlist.

- [ ] **Step 1: Retire the allowlist in the drift-guard test (red)**

In `arsenal/tests/test_arsenal_probes.py`: delete the `LEGACY_UNSURFACED = {...}` set, and simplify the guard to require ALL cbb-script tools be skill-named:

```python
def test_every_cbb_probe_named_in_a_skill():
    probes = [t["name"] for t in load_registry()
              if t.get("engine") == "cbb-script" and t.get("name")]
    assert probes, "no cbb-script probes registered"
    bodies = _skill_bodies()
    missing = [p for p in probes if p not in bodies]
    assert not missing, f"cbb-script probes not named in any skill: {missing}"
```

Also append the 5 pointer asserts:

```python
def test_h1_idor_pointer():        _assert_probe_block("idor-hunting", "h1-idor-scanner")
def test_h1_oauth_pointer():       _assert_probe_block("oauth-saml-sso", "h1-oauth-tester")
def test_h1_race_pointer():        _assert_probe_block("race-condition", "h1-race")
def test_zero_day_fuzzer_pointer(): _assert_probe_block("rce-injection", "zero-day-fuzzer")
def test_multipart_mutator_pointer(): _assert_probe_block("parameter-pollution", "multipart-mutator")
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k "named_in_a_skill or pointer" -v`
Expected: FAIL — the 7 monoliths + 5 not-yet-surfaced probes are unnamed; the 5 pointer tests fail.

- [ ] **Step 3: Prune the 7 monolith entries from `arsenal/tools.yaml`**

Delete the full `- name: <t>` … entry (all its keys, through the line before the next `- name:`) for each of: `recon-engine`, `vuln-scanner`, `cve-scan`, `secrets-hunter`, `cicd-scanner`, `scope-aggregator`, `spray-orchestrator`. Leave every other entry intact.

- [ ] **Step 4: Append the 5 probe blocks (append-only, end of each skill)**

`arsenal/skills/idor-hunting/SKILL.md`:

```markdown

## Probe (A3 runner)

IDOR/BOLA across user contexts: `python3 -m amaterasu.arsenal.runner run h1-idor-scanner --target <url> --egress direct`
→ replays object-identifier requests (IDs/UUIDs) across user contexts to surface
broken object-level authorization. Active; authenticated, in-scope endpoints only.
```

`arsenal/skills/oauth-saml-sso/SKILL.md`:

```markdown

## Probe (A3 runner)

OAuth/OIDC flow tester: `python3 -m amaterasu.arsenal.runner run h1-oauth-tester --target <url> --egress direct`
→ probes redirect_uri validation, state/CSRF, and token leakage on a login flow.
Active; in-scope only.
```

`arsenal/skills/race-condition/SKILL.md`:

```markdown

## Probe (A3 runner)

Concurrency race prober: `python3 -m amaterasu.arsenal.runner run h1-race --target <url> --egress direct`
→ fires concurrent requests at a state-changing endpoint (coupon redeem, balance
transfer, vote) to surface TOCTOU/over-redemption. Active; in-scope, idempotency-unsafe.
```

`arsenal/skills/rce-injection/SKILL.md`:

```markdown

## Probe (A3 runner)

Anomaly fuzzer (last resort): `python3 -m amaterasu.arsenal.runner run zero-day-fuzzer --target <url> --egress direct`
→ when known-pattern scanners come up empty, fuzzes for novel/anomalous behaviour
and crashes. Active; noisy — in-scope only, after the targeted skills.
```

`arsenal/skills/parameter-pollution/SKILL.md`:

```markdown

## Probe (A3 runner)

Multipart mutator: `python3 -m amaterasu.arsenal.runner run multipart-mutator --target <url> --egress direct`
→ mutates multipart/form-data boundaries, filenames, and content-types past
parser/filter quirks on an upload endpoint. Active; in-scope only.
```

- [ ] **Step 5: Run the drift-guard + pointer tests + registry validation**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py arsenal/tests/test_registry.py arsenal/tests/test_recon_skills_extraction.py -q`
Expected: PASS — every cbb-script tool is now skill-named, registry valid after the 7 prunes, no skill clobbered.

- [ ] **Step 6: Re-ingest RAG (from the PARENT dir)**

Run: `cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.rag.build ingest`
Expected: `Ingested N chunks`, no error.

- [ ] **Step 7: Commit**

```bash
git add arsenal/tools.yaml arsenal/tests/test_arsenal_probes.py \
        arsenal/skills/idor-hunting/SKILL.md arsenal/skills/oauth-saml-sso/SKILL.md \
        arsenal/skills/race-condition/SKILL.md arsenal/skills/rce-injection/SKILL.md \
        arsenal/skills/parameter-pollution/SKILL.md
git commit -m "feat(arsenal): surface 5 legacy probes in their skills, prune 7 monoliths, retire LEGACY_UNSURFACED"
```

---

## Task 5: Doctor binary-resolution (§5, offline)

**Files:**
- Modify: `arsenal/runner.py`
- Test: `arsenal/tests/test_runner_doctor.py` (create)

**Interfaces:**
- Produces: `arsenal.runner.tool_binary(tool: dict) -> str` — the executable token of a tool's `invoke` (first shlex token).

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_runner_doctor.py`:

```python
from amaterasu.arsenal.runner import tool_binary


def test_tool_binary_when_name_equals_binary():
    assert tool_binary({"name": "nuclei", "invoke": "nuclei -u {target}"}) == "nuclei"


def test_tool_binary_when_name_differs_from_binary():
    # httpx-fp runs the httpx binary — doctor must check 'httpx', not 'httpx-fp'
    assert tool_binary({"name": "httpx-fp", "invoke": "httpx -u {target} -json"}) == "httpx"


def test_tool_binary_for_cbb_script_is_interpreter():
    assert tool_binary({"name": "sspp-probe",
                        "invoke": "python3 /workspace/x/sspp_probe.py {target}"}) == "python3"
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_runner_doctor.py -v`
Expected: FAIL — `tool_binary` doesn't exist.

- [ ] **Step 3: Add `tool_binary` and use it in `doctor`**

In `arsenal/runner.py` (`shlex` is already imported), add near `build_command`:

```python
def tool_binary(tool: dict) -> str:
    """The executable a tool actually runs — the first shlex token of its
    invoke template. Lets doctor check the real binary, not the registry name
    (e.g. httpx-fp -> httpx)."""
    return shlex.split(tool["invoke"])[0]
```

In `doctor()`, change the `which` line:

```python
            r = subprocess.run(["docker", "exec", CONTAINER, "which", t["name"]],
```

to:

```python
            r = subprocess.run(["docker", "exec", CONTAINER, "which", tool_binary(t)],
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_runner_doctor.py arsenal/tests/test_registry.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/runner.py arsenal/tests/test_runner_doctor.py
git commit -m "fix(arsenal): doctor checks the real binary (shlex token of invoke), not the registry name"
```

---

## Task 6: Lint carries (§6)

**Files:**
- Modify: `arsenal/tests/test_arsenal_probes.py`, `arsenal/runner.py`, `arsenal/tests/test_egress_wrapper.py`

**Interfaces:** none (pure hygiene; no behaviour change).

- [ ] **Step 1: Hoist mid-file imports in `test_arsenal_probes.py`**

Move the `from amaterasu.arsenal.registry import load_registry` and `from amaterasu.rag.config import ARSENAL_SKILLS` lines from wherever they sit mid-file to the import block at the very top of the file (next to the existing `import importlib.util` / `import json` / `from pathlib import Path`). Remove the mid-file copies.

- [ ] **Step 2: Make `_import_root()` robust in `arsenal/runner.py`**

Replace:

```python
def _import_root() -> str:
    # COMPOSE_FILE = <root>/amaterasu/arsenal/docker/docker-compose.yml
    return str(COMPOSE_FILE.parents[3])
```

with (derive from this module's own location + assert):

```python
def _import_root() -> str:
    # runner.py = <import_root>/amaterasu/arsenal/runner.py
    root = Path(__file__).resolve().parents[2]
    assert (root / "amaterasu").is_dir(), f"import root not resolvable from {__file__}"
    return str(root)
```

(`Path` is already imported in `arsenal/runner.py`.)

- [ ] **Step 3: Hoist the `SCAN_CONTAINER` import in `test_egress_wrapper.py`**

Move the `from amaterasu.arsenal.egress.config import ... SCAN_CONTAINER` import from inside the test function body to the module-top import block (the file already imports `PROXY_URL, SCAN_CONTAINER` at top — if so, just delete the redundant in-function import).

- [ ] **Step 4: Run the touched suites to confirm no behaviour change**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py arsenal/tests/test_egress_wrapper.py arsenal/tests/test_runner_egress.py -q`
Expected: PASS (same tests, cleaner imports; `_import_root` still resolves).

- [ ] **Step 5: Commit**

```bash
git add arsenal/tests/test_arsenal_probes.py arsenal/runner.py arsenal/tests/test_egress_wrapper.py
git commit -m "chore(arsenal): lint carries — hoist imports, robust _import_root with assert"
```

---

## Task 7: Image tool installs (§5, Phase 2 — live-gated on a docker build)

**Files:**
- Modify: `arsenal/docker/Dockerfile`

**Interfaces:** none (image contents). Acceptance is a successful build + `doctor`.

- [ ] **Step 1: Add the install block**

In `arsenal/docker/Dockerfile`, after the existing `RUN go install …leaklens…` line, add a layer installing the genuinely-missing tools (pip for the pip-published ones; git-clone + symlink for the rest, matching the repo's existing tool idiom):

```dockerfile
# Registry tools absent from the Kali base (doctor flagged them after the
# binary-resolution fix). pip where published, git-clone + symlink otherwise.
RUN pip3 install --no-cache-dir --break-system-packages arjun cloud_enum \
 && for repo in ticarpi/jwt_tool punk-security/dnsreaper GerbenJavado/LinkFinder almandin/fuxploider; do \
        name=$(basename "$repo"); \
        git clone --depth 1 "https://github.com/$repo" "/opt/$name" \
        && (pip3 install --no-cache-dir --break-system-packages -r "/opt/$name/requirements.txt" || true); \
    done \
 && ln -sf /opt/jwt_tool/jwt_tool.py   /usr/local/bin/jwt_tool \
 && ln -sf /opt/dnsreaper/main.py      /usr/local/bin/dnsreaper \
 && ln -sf /opt/LinkFinder/linkfinder.py /usr/local/bin/linkfinder \
 && ln -sf /opt/fuxploider/fuxploider.py /usr/local/bin/fuxploider \
 && git clone --depth 1 https://github.com/lobuhi/byp4xx /opt/byp4xx \
 && ln -sf /opt/byp4xx/byp4xx.sh /usr/local/bin/byp4xx \
 && chmod +x /usr/local/bin/jwt_tool /usr/local/bin/dnsreaper \
             /usr/local/bin/linkfinder /usr/local/bin/fuxploider /usr/local/bin/byp4xx
```

- [ ] **Step 2: Build the image (the live gate)**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu/arsenal/docker && docker build -t amaterasu-arsenal:latest --build-arg WITH_METASPLOIT=false .`
Expected: build succeeds. (If a single tool's clone/symlink path is wrong, fix that one line and rebuild — the build is the verification.)

- [ ] **Step 3: Confirm doctor sees them**

Run (from the parent): `cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.arsenal.runner doctor`
Expected: `arjun`, `jwt_tool`, `dnsreaper`, `byp4xx`, `cloud_enum`, `linkfinder`, `fuxploider` no longer in the missing list, and `httpx-fp` not falsely flagged.

- [ ] **Step 4: Commit**

```bash
git add arsenal/docker/Dockerfile
git commit -m "feat(arsenal): install arjun/jwt_tool/dnsreaper/byp4xx/cloud_enum/linkfinder/fuxploider in the image"
```

> If docker isn't available now, land Steps 1+4 (the Dockerfile change) and record Steps 2–3 as the deferred live gate — do not claim them done.

---

## Task 8: Whole-batch verification

**Files:** none (verification only).

- [ ] **Step 1: Full offline suite**

Run: `python3 -m pytest arsenal/tests rag/tests agent/tests plugin/tests -q`
Expected: all green (recon gate, budget, preflight, drift-guard with no allowlist, doctor binary, lint).

- [ ] **Step 2: Spot-check the new defaults didn't regress the CLI**

Run: `python3 -m amaterasu.agent.orchestrator --help 2>&1 | grep -E 'max-hunts|egress'`
Expected: `--max-hunts` shows no hard default (scaled), `--egress` defaults proxy.

- [ ] **Step 3: (No commit — verification task.)** If Task 7's build was deferred, note it in the handoff so it isn't mistaken for done.

---

## Self-Review notes (for the executor)

- **Spec coverage:** §1→T1, §2→T2, §3→T3, §4→T4, §5-doctor→T5, §6→T6, §5-image→T7, acceptance→T8.
- **Phase discipline:** T1–T6 offline; T7 is the only docker/live task; no commit mixes Phase-1 code with the Dockerfile.
- **Type consistency:** `compute_hunt_budget(explicit, live_hosts)->int`, `_host_signal_score(fp)->float`, `burp_status(jar_set, endpoint_up)->str`, `tool_binary(tool)->str` are named identically in their Interfaces, tests, and implementations.
- **`--max-hunts` sentinel:** default `None` in argparse AND in `run()`; explicit value honored by `compute_hunt_budget` first branch (tested).
- **Allowlist retirement is safe:** after T4 every cbb-script tool (the 4 prior probes + 5 surfaced + cloud-recon) is skill-named; the 7 pruned are gone from the registry, so the guard with no allowlist is green.
- **Doctor fix scope:** `tool_binary` only changes which string `which` receives; cbb-script tools are still skipped by the `engine in (kali, extra)` filter, so the interpreter token is never checked.
