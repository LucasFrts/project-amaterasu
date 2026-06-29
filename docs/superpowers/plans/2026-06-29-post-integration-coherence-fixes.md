# Post-Integration Coherence Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the five post-integration coherence seams — make the 4 new probes agent-reachable (skill pointers + drift-guard), refresh the stale arsenal-inventory skill, correct the model docs, and fix the two egress bugs (start-coupling + direct-tier topology).

**Architecture:** One plan, two phases. Phase 1 (Tasks 1–3) is offline content/test/docs — no docker, fully testable. Phase 2 (Tasks 4–5) is docker/egress code whose live behaviour is acceptance-gated. Phase 1 commits never touch egress/docker; Phase 2 commits never touch skills/docs.

**Tech Stack:** Markdown skills; Python 3 stdlib + pytest; `amaterasu.arsenal.registry` (`load_registry`); `amaterasu.rag.config.ARSENAL_SKILLS`; `amaterasu.arsenal.egress.wrapper` / `config`; `amaterasu.arsenal.runner`; `docker compose`; YAML.

## Global Constraints

- **Tests run INSIDE the repo:** `python3 -m pytest arsenal/tests …` (a root `conftest.py` puts the import root on `sys.path`; no `PYTHONPATH`). Runtime `python3 -m amaterasu.…` commands run from the PARENT dir.
- **Append-only on existing skills.** Never rewrite a home skill's existing sections; only append a new `## Probe (A3 runner)` block. The ENRICH guard asserts a pre-existing marker survives.
- **Edit `arsenal/skills/<name>/SKILL.md` only** (the `skills/<name>` entries are symlinks to these; RAG ingests `arsenal/skills`).
- **Phase split is binding.** Phase-1 commits touch only `.md` + `arsenal/tests`. Phase-2 commits touch only `arsenal/docker`, `arsenal/runner.py`, `arsenal/egress/*`, and their tests. Never both in one commit.
- **Fail-closed egress preserved.** Removing a `depends_on` must not let a tool egress before the firewall/Proton path is up.
- **`POOL_SIZE` ↔ egress-N service count invariant** (`arsenal/egress/config.py`) is untouched.
- **`LEGACY_UNSURFACED` allowlist** (drift-guard) = exactly: `recon-engine`, `vuln-scanner`, `cve-scan`, `secrets-hunter`, `cicd-scanner`, `h1-idor-scanner`, `h1-oauth-tester`, `h1-race`, `zero-day-fuzzer`, `multipart-mutator`, `scope-aggregator`, `spray-orchestrator`.

---

## File Structure

| File | Responsibility | Action |
|---|---|---|
| `arsenal/skills/prototype-pollution/SKILL.md` | sspp-probe pointer | Append (Task 1) |
| `arsenal/skills/lfi-path-traversal/SKILL.md` | cspt-finder pointer | Append (Task 1) |
| `arsenal/skills/recon-leak-hunting/SKILL.md` | origin-ip-unmask pointer | Append (Task 1) |
| `arsenal/skills/finding-validation/SKILL.md` | response-differ pointer | Append (Task 1) |
| `arsenal/tests/test_arsenal_probes.py` | drift-guard + 4 enrich asserts | Modify (Task 1) |
| `arsenal/skills/external-tool-arsenal/SKILL.md` | real registry inventory | Modify (Task 2) |
| `CLAUDE.md` | DeepSeek model reality | Modify (Task 3) |
| `arsenal/docker/docker-compose.yml` | drop hard haproxy dep | Modify (Task 4) |
| `arsenal/runner.py` | mode-aware ensure + proxy preflight | Modify (Task 4) |
| `arsenal/tests/test_runner_egress.py` | services-for-mode + preflight unit tests | Create (Task 4) |
| `arsenal/egress/wrapper.py` | direct → SCAN_CONTAINER | Modify (Task 5) |
| `arsenal/tests/test_egress_wrapper.py` | flip direct-http test | Modify (Task 5) |

---

## Task 1: Probe → skill pointers + drift-guard (Phase 1)

**Files:**
- Modify: `arsenal/skills/{prototype-pollution,lfi-path-traversal,recon-leak-hunting,finding-validation}/SKILL.md`
- Test: `arsenal/tests/test_arsenal_probes.py`

**Interfaces:**
- Consumes: `amaterasu.arsenal.registry.load_registry()` (returns `list[dict]`, each a tool with `name`/`engine`); `amaterasu.rag.config.ARSENAL_SKILLS` (a `pathlib.Path` to `arsenal/skills`).
- Produces: 4 skills each containing a literal `## Probe (A3 runner)` section naming the probe's catalog name; a drift-guard test other tasks rely on staying green.

- [ ] **Step 1: Write the drift-guard + 4 enrich tests (failing)**

Append to `arsenal/tests/test_arsenal_probes.py`:

```python
from amaterasu.arsenal.registry import load_registry
from amaterasu.rag.config import ARSENAL_SKILLS

# Legacy claude-bug-bounty orchestrator carryovers not wired into amaterasu's
# phase machine. TODO: triage — prune dead vs surface; then shrink this set.
LEGACY_UNSURFACED = {
    "recon-engine", "vuln-scanner", "cve-scan", "secrets-hunter", "cicd-scanner",
    "h1-idor-scanner", "h1-oauth-tester", "h1-race", "zero-day-fuzzer",
    "multipart-mutator", "scope-aggregator", "spray-orchestrator",
}


def _skill_bodies() -> str:
    return "\n".join(p.read_text(encoding="utf-8")
                     for p in ARSENAL_SKILLS.glob("*/SKILL.md"))


def test_every_cbb_probe_named_in_a_skill():
    probes = [t["name"] for t in load_registry()
              if t.get("engine") == "cbb-script" and t.get("name")
              and t["name"] not in LEGACY_UNSURFACED]
    assert probes, "no surfaceable cbb-script probes registered"
    bodies = _skill_bodies()
    missing = [p for p in probes if p not in bodies]
    assert not missing, f"cbb-script probes not named in any skill: {missing}"


def _assert_probe_block(skill: str, probe: str):
    text = (ARSENAL_SKILLS / skill / "SKILL.md").read_text(encoding="utf-8")
    assert "## Probe (A3 runner)" in text, f"{skill}: missing probe block"
    assert probe in text, f"{skill}: probe {probe!r} not named"


def test_sspp_probe_pointer_in_prototype_pollution():
    _assert_probe_block("prototype-pollution", "sspp-probe")


def test_cspt_finder_pointer_in_lfi_path_traversal():
    _assert_probe_block("lfi-path-traversal", "cspt-finder")


def test_origin_ip_unmask_pointer_in_recon_leak_hunting():
    _assert_probe_block("recon-leak-hunting", "origin-ip-unmask")


def test_response_differ_pointer_in_finding_validation():
    _assert_probe_block("finding-validation", "response-differ")
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k "named_in_a_skill or pointer" -v`
Expected: FAIL — drift-guard reports the 4 probes missing; each pointer test fails (no `## Probe (A3 runner)` block yet).

- [ ] **Step 3: Append the sspp-probe block to prototype-pollution**

Append to the END of `arsenal/skills/prototype-pollution/SKILL.md` (do not touch existing sections; `## What Is Prototype Pollution` must survive):

```markdown

## Probe (A3 runner)

Server-side prototype pollution: `python3 -m amaterasu.arsenal.runner run sspp-probe --target <url> --egress direct`
→ POSTs `__proto__`/`constructor` JSON bodies and watches for the HTTP 510 /
fresh 5xx tell (Node/Express). Use on a JSON POST endpoint; active tier, in-scope only.
```

- [ ] **Step 4: Append the cspt-finder block to lfi-path-traversal**

Append to the END of `arsenal/skills/lfi-path-traversal/SKILL.md` (`## Crown Jewel Targets` must survive):

```markdown

## Probe (A3 runner)

Client-side path-traversal sinks: `python3 -m amaterasu.arsenal.runner run cspt-finder --target <js-or-page-url> --egress proxy`
→ scans fetch/axios/XHR calls whose URL is built from location/route/path input,
returning a CSPT candidate shortlist to drive with `../` toward same-origin
request redirection (→ XSS/CSRF/info-leak). Passive (static scan).
```

- [ ] **Step 5: Append the origin-ip-unmask block to recon-leak-hunting**

Append to the END of `arsenal/skills/recon-leak-hunting/SKILL.md` (`## Crown Jewel Targets` must survive):

```markdown

## Probe (A3 runner)

CDN origin-IP unmask: `python3 -m amaterasu.arsenal.runner run origin-ip-unmask --target <domain> --egress proxy`
→ correlates crt.sh cert history, passive DNS, and favicon-hash matches into a
cross-source-ranked list of candidate origin IPs (test for direct access / WAF
bypass). Passive; verify each candidate with `curl --resolve` and confirm scope.
```

- [ ] **Step 6: Append the response-differ block to finding-validation**

Append to the END of `arsenal/skills/finding-validation/SKILL.md` (`## THE 7-QUESTION GATE` must survive):

```markdown

## Probe (A3 runner)

Behaviour-change verdict: `python3 -m amaterasu.arsenal.runner run response-differ --target <url> --egress proxy`
→ compares a baseline response against a payload variant by
status/length/time/body-similarity and returns a significant/not verdict, so a
blind-injection candidate isn't chased on response noise. Passive; needs a stable
baseline (sample twice on dynamic pages).
```

- [ ] **Step 7: Run the tests to verify they pass**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k "named_in_a_skill or pointer" -v`
Expected: PASS (drift-guard + 4 pointer tests).

- [ ] **Step 8: Run the recon-skills enrich suite to confirm nothing clobbered**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -q`
Expected: PASS (the append-only edits didn't disturb existing skill content).

- [ ] **Step 9: Commit**

```bash
git add arsenal/skills/prototype-pollution/SKILL.md arsenal/skills/lfi-path-traversal/SKILL.md \
        arsenal/skills/recon-leak-hunting/SKILL.md arsenal/skills/finding-validation/SKILL.md \
        arsenal/tests/test_arsenal_probes.py
git commit -m "feat(skills): surface the 4 A3 probes in their home skills + drift-guard (coherence 1/5)"
```

---

## Task 2: Refresh `external-tool-arsenal` skill + RAG re-ingest (Phase 1)

**Files:**
- Modify: `arsenal/skills/external-tool-arsenal/SKILL.md`
- Test: `arsenal/tests/test_arsenal_probes.py`

**Interfaces:**
- Consumes: nothing new.
- Produces: the skill body references the real registry (`tools.yaml`, `runner list`/`doctor`, the cbb-script probes) — asserted by a new test.

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_arsenal_probes.py`:

```python
def test_external_tool_arsenal_describes_real_registry():
    text = (ARSENAL_SKILLS / "external-tool-arsenal" / "SKILL.md").read_text(encoding="utf-8")
    assert "tools.yaml" in text, "must point at the real registry"
    assert "runner list" in text, "must name the live-inventory command"
    assert "cbb-script" in text, "must mention the cbb-script engine"
    # the 4 probes are surfaced here too
    for probe in ("response-differ", "sspp-probe", "cspt-finder", "origin-ip-unmask"):
        assert probe in text, f"missing probe mention: {probe}"
    # the stale legacy claim is gone
    assert "knows about ~50 tools" not in text, "stale legacy inventory line still present"
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k external_tool_arsenal -v`
Expected: FAIL — body still describes `tools/external_arsenal.sh` and "~50 tools".

- [ ] **Step 3: Replace the "What it covers" section**

In `arsenal/skills/external-tool-arsenal/SKILL.md`, replace the entire `## What it covers` section (from the `## What it covers` heading through the `- **Misc** — gf, qsreplace, anew, interactsh-client` line, i.e. everything before `## REQUIRED: egress/VPN layer before running any tool`) with:

```markdown
## What it covers

The live tool registry is `arsenal/tools.yaml` (39 curated, single-shot,
target-runnable tools). Inspect it from the import root:

```
python3 -m amaterasu.arsenal.runner list      # full catalog (name, engine, safety)
python3 -m amaterasu.arsenal.runner doctor    # which tools are present in the container
python3 -m amaterasu.arsenal.runner run <tool> --target <url> --egress <tier>
```

Tools declare an `engine`:

- **kali** — binary on PATH in the Kali base image (subfinder, httpx, dnsx,
  naabu, katana, gau, nuclei, dalfox, ffuf, arjun, sqlmap, leaklens, …).
- **extra** — added by the overlay image (XSStrike, Metasploit).
- **cbb-script** — Python/stdlib orchestrators in `amaterasu/dependencies/`, run
  via the runner. Includes the clean-room probes: `response-differ`
  (baseline-vs-variant verdict), `sspp-probe` (server-side prototype pollution),
  `cspt-finder` (client-side path-traversal sinks), `origin-ip-unmask` (CDN
  origin-IP ranking). Each probe is also pointed to from its home hunt skill.

`runner list` / `doctor` are the single source of truth — not any hand-kept list.
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k external_tool_arsenal -v`
Expected: PASS.

- [ ] **Step 5: Confirm the skill still RAG-ingests**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -q`
Expected: PASS (no frontmatter/structure regression).

- [ ] **Step 6: Re-ingest RAG and sanity-check (from the PARENT dir)**

Run:
```bash
cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.rag.build ingest
```
Expected: `Ingested N chunks` with no error.

Then sanity (still from the parent):
```bash
python3 -m amaterasu.rag.build query "server-side prototype pollution probe" --source arsenal --k 5
```
Expected: the `prototype-pollution` skill appears in the results (it now names `sspp-probe`).

- [ ] **Step 7: Commit**

```bash
git add arsenal/skills/external-tool-arsenal/SKILL.md arsenal/tests/test_arsenal_probes.py
git commit -m "fix(skills): external-tool-arsenal points at the real tools.yaml registry (coherence 2)"
```

---

## Task 3: Correct the model docs (Phase 1)

**Files:**
- Modify: `CLAUDE.md`

**Interfaces:** none (doc-only).

- [ ] **Step 1: Replace the per-phase model section**

In `CLAUDE.md`, find the `### Per-phase model selection (cost-optimized, in `config.py`)` block and replace its body bullets with the DeepSeek reality:

```markdown
### Per-phase model selection (cost-optimized, in `config.py`)

Provider default is **DeepSeek** (cheap). The per-phase map picks a tier; the
back-compat `MODEL_*` names now resolve to DeepSeek ids:
- `MODEL_CHEAP` → `DS_FLASH` (triage, report, no-signal/low-confidence hunt)
- `MODEL_MID` → `DS_PRO` (cve_analyst, hunt on real leads, validate)
- `MODEL_HEAVY` → `DS_PRO` (same id as PRO, run with thinking at max) — used only
  via the senior consult, never as an auto phase model.
- `--model X` forces X on every phase (and the senior). `--provider claude-code`
  forces the legacy Claude path (the old opus/sonnet/haiku mapping).
```

- [ ] **Step 2: Fix the senior-consult wording**

In `CLAUDE.md`, in the `### Senior consult layer` paragraph, change "consults an opus senior" to "consults a senior tier (`MODEL_HEAVY` = DS_PRO + max thinking under the default provider; opus under `--provider claude-code`)". Leave the rest of the paragraph intact.

- [ ] **Step 3: Verify no stale "opus 4.8"/"sonnet 4.6"/"haiku 4.5" auto-phase claims remain**

Run: `grep -nE 'opus 4.8|sonnet 4.6|haiku 4.5' CLAUDE.md`
Expected: no line still claims these are the *auto phase* models (a historical mention inside the corrected senior paragraph is fine).

- [ ] **Step 4: Commit**

```bash
git add CLAUDE.md
git commit -m "docs(amaterasu): model section reflects DeepSeek default provider (coherence 4)"
```

---

## Task 4: Egress 3a — decouple container start from the VPNGate pool (Phase 2)

**Files:**
- Modify: `arsenal/docker/docker-compose.yml`, `arsenal/runner.py`
- Test: `arsenal/tests/test_runner_egress.py` (create)

**Interfaces:**
- Consumes: `amaterasu.arsenal.egress.wrapper.EgressError`.
- Produces:
  - `runner.services_for(mode: str) -> list[str]` — pure; `"off"`/`"proxy"` → `["amaterasu-arsenal"]`, `"direct"` → `["proton-egress", "amaterasu-arsenal-scan"]`.
  - `runner.require_proxy_ready(haproxy_up: bool) -> None` — raises `EgressError` when `haproxy_up` is False; returns None otherwise.
  - `runner.ensure_container(mode: str = "off") -> bool` — brings up `services_for(mode)` with `AMATERASU_DIR` set to the import root; returns whether the relevant container is running.

- [ ] **Step 1: Write the failing unit tests**

Create `arsenal/tests/test_runner_egress.py`:

```python
import pytest

from amaterasu.arsenal import runner
from amaterasu.arsenal.egress.wrapper import EgressError


def test_services_for_off_and_proxy_use_main_only():
    assert runner.services_for("off") == ["amaterasu-arsenal"]
    assert runner.services_for("proxy") == ["amaterasu-arsenal"]


def test_services_for_direct_brings_up_proton_and_scan():
    assert runner.services_for("direct") == ["proton-egress", "amaterasu-arsenal-scan"]


def test_require_proxy_ready_raises_when_down():
    with pytest.raises(EgressError):
        runner.require_proxy_ready(False)


def test_require_proxy_ready_ok_when_up():
    assert runner.require_proxy_ready(True) is None


def test_compose_has_no_hard_haproxy_dependency_on_arsenal():
    import yaml
    from amaterasu.arsenal.config import COMPOSE_FILE
    spec = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    dep = spec["services"]["amaterasu-arsenal"].get("depends_on") or {}
    assert "haproxy" not in dep, "amaterasu-arsenal must not hard-depend on haproxy"
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m pytest arsenal/tests/test_runner_egress.py -v`
Expected: FAIL — `services_for`/`require_proxy_ready` don't exist; the compose still has the `haproxy` dependency.

- [ ] **Step 3: Remove the hard haproxy dependency in compose**

In `arsenal/docker/docker-compose.yml`, under the `amaterasu-arsenal:` service, delete these three lines:

```yaml
    depends_on:
      haproxy:
        condition: service_started
```

(Leave every other service and the `amaterasu-arsenal-scan` `depends_on proton-egress` block unchanged.)

- [ ] **Step 4: Add the pure helpers + mode-aware ensure_container to runner.py**

In `arsenal/runner.py`, add `import os` near the top imports if absent, and `from amaterasu.arsenal.egress.wrapper import EgressError` at module level. Replace the existing `ensure_container` function (currently `def ensure_container() -> bool:` running `docker compose -f compose up -d`) with:

```python
def services_for(mode: str) -> list[str]:
    """Compose services a given egress mode needs brought up."""
    if mode == "direct":
        return ["proton-egress", "amaterasu-arsenal-scan"]
    return ["amaterasu-arsenal"]


def require_proxy_ready(haproxy_up: bool) -> None:
    """Fail closed when --egress proxy is requested but the pool isn't up."""
    if not haproxy_up:
        raise EgressError("egress proxy pool is down — run "
                          "arsenal/docker/egress-up.sh first")


def _import_root() -> str:
    # COMPOSE_FILE = <root>/amaterasu/arsenal/docker/docker-compose.yml
    return str(COMPOSE_FILE.parents[3])


def ensure_container(mode: str = "off") -> bool:
    """Bring up only the services `mode` needs (via the A3 compose) if down."""
    if mode != "direct" and _container_running():
        return True
    env = {**os.environ, "AMATERASU_DIR": _import_root()}
    subprocess.run(["docker", "compose", "-f", str(COMPOSE_FILE),
                    "up", "-d", *services_for(mode)],
                   capture_output=True, text=True, env=env)
    if mode == "direct":
        q = subprocess.run(["docker", "ps", "--filter", "name=amaterasu-arsenal-scan",
                            "--format", "{{.Names}}"], capture_output=True, text=True)
        return "amaterasu-arsenal-scan" in q.stdout.split()
    return _container_running()
```

- [ ] **Step 5: Wire the proxy preflight + mode into the `run` CLI path**

In `arsenal/runner.py`, in the CLI `run` branch (currently `if not ensure_container(): … ` before the `run_tool(...)` call), replace that guard with the mode-aware version + proxy preflight:

```python
        if a.egress == "proxy":
            hap = subprocess.run(["docker", "ps", "--filter", "name=amaterasu-haproxy",
                                  "--format", "{{.Names}}"], capture_output=True, text=True)
            try:
                require_proxy_ready("amaterasu-haproxy" in hap.stdout.split())
            except EgressError as exc:
                print(str(exc)); return 1
        if not ensure_container(a.egress):
            print(f"container for --egress {a.egress} not available — see amaterasu/arsenal/docker/")
            return 1
```

(Keep the subsequent `run_tool(..., egress=a.egress, allow_bare=a.allow_bare)` call as-is.)

- [ ] **Step 6: Point `doctor` at the off path**

In `arsenal/runner.py`, in `doctor()`, change `up = ensure_container()` to `up = ensure_container("off")`.

- [ ] **Step 7: Run the unit tests to verify they pass**

Run: `python3 -m pytest arsenal/tests/test_runner_egress.py -v`
Expected: PASS (helpers exist; compose has no haproxy dep).

- [ ] **Step 8: Validate compose still parses + interpolates**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu/arsenal/docker && docker compose -f docker-compose.yml config >/dev/null && echo OK`
Expected: `OK` (no schema error from the removed `depends_on`).

- [ ] **Step 9: Commit**

```bash
git add arsenal/docker/docker-compose.yml arsenal/runner.py arsenal/tests/test_runner_egress.py
git commit -m "fix(arsenal): decouple container start from the VPNGate pool; proxy preflight (egress 3a)"
```

---

## Task 5: Egress 3b — route the direct tier through the Proton netns (Phase 2)

**Files:**
- Modify: `arsenal/egress/wrapper.py`
- Test: `arsenal/tests/test_egress_wrapper.py`

**Interfaces:**
- Consumes: `services_for`/`ensure_container("direct")` from Task 4 (so a direct run brings up the scan + proton containers).
- Produces: `plan_egress(tool, parts, "direct", main_container=...)` returns an `EgressPlan` whose `container == SCAN_CONTAINER` for ALL direct tools (raw-SYN or not).

- [ ] **Step 1: Flip the failing wrapper test**

In `arsenal/tests/test_egress_wrapper.py`, replace `test_direct_mode_runs_unwrapped_in_main_container` (it currently asserts the HTTP tool runs in `MAIN`) with:

```python
def test_direct_mode_routes_http_to_scan_container():
    from amaterasu.arsenal.egress.config import SCAN_CONTAINER
    plan = plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "direct", main_container=MAIN)
    assert plan.container == SCAN_CONTAINER   # only the scan ctr is on the Proton netns
    assert plan.env == {}                     # netns-tunnelled, no proxy env
    assert plan.argv == ["httpx", "-u", "x"]  # unwrapped
```

(Leave `test_direct_mode_routes_raw_syn_to_scan_container` as-is — it already expects `SCAN_CONTAINER`.)

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_egress_wrapper.py -k direct -v`
Expected: FAIL — `test_direct_mode_routes_http_to_scan_container` gets `MAIN` (current code returns `main_container` for non-raw-SYN direct).

- [ ] **Step 3: Route all direct tools to the scan container**

In `arsenal/egress/wrapper.py`, replace the `if mode == "direct":` block (currently special-cases `raw_syn` then returns `main_container`) with:

```python
    if mode == "direct":
        # Only amaterasu-arsenal-scan joins the Proton netns (compose
        # network_mode: container:amaterasu-proton-egress). Route ALL direct-tier
        # tools there so trusted traffic actually rides the tunnel — the main
        # arsenal container is firewalled to haproxy only and would leak/block.
        return EgressPlan(SCAN_CONTAINER, list(parts), {})
```

(The `raw_syn` variable is still used by the `proxy` branch below; leave that branch unchanged.)

- [ ] **Step 4: Run the wrapper tests to verify they pass**

Run: `python3 -m pytest arsenal/tests/test_egress_wrapper.py -v`
Expected: PASS (both direct tests now route to `SCAN_CONTAINER`; proxy/off/unknown unchanged).

- [ ] **Step 5: Commit**

```bash
git add arsenal/egress/wrapper.py arsenal/tests/test_egress_wrapper.py
git commit -m "fix(arsenal): direct egress tier runs in the Proton-netns scan container (egress 3b)"
```

---

## Task 6: Full-suite verification + live egress gate

**Files:** none (verification only).

- [ ] **Step 1: Run the full offline suite**

Run: `python3 -m pytest arsenal/tests rag/tests agent/tests plugin/tests -q`
Expected: all green (probe pointers + drift-guard + arsenal-skill refresh + runner/egress unit tests).

- [ ] **Step 2: Live egress acceptance (the only non-offline part — needs docker)**

These require a built `amaterasu-arsenal:latest` image and the egress prereqs
(`docs/egress-bringup.md`). They are the acceptance gate for Phase 2; if docker
isn't available now, record them as the deferred live gate.

```bash
# 3a — arsenal starts WITHOUT the VPNGate pool:
cd /home/lucas/projects/bug-bounty && AMATERASU_DIR=$PWD \
  docker compose -f amaterasu/arsenal/docker/docker-compose.yml up -d amaterasu-arsenal
python3 -m amaterasu.arsenal.runner doctor      # expect: container amaterasu-arsenal: UP

# 3b — direct tier egresses via Proton, not the bare host:
./amaterasu/arsenal/docker/egress-up.sh         # provisions proton + pool
python3 -m amaterasu.arsenal.runner run httpx --target https://api.ipify.org --egress direct
# expect: the returned IP == the ProtonVPN exit IP, NOT the host's real IP
```

Expected: `doctor` UP without the pool; the direct-tier IP equals the Proton exit.

- [ ] **Step 3: (No commit — verification task.)** If the live gate is deferred, note it in the PR/handoff so it isn't mistaken for done.

---

## Self-Review notes (for the executor)

- **Spec coverage:** finding 1 → Task 1 (4 pointers) + the drift-guard; finding 2 → Task 2; finding 4 → Task 3; finding 5 → Task 1 drift-guard (+ `LEGACY_UNSURFACED` allowlist); finding 3a → Task 4; finding 3b → Task 5; acceptance → Task 6.
- **Phase discipline:** Tasks 1–3 commit only `.md` + `arsenal/tests`; Tasks 4–5 commit only docker/runner/egress + their tests. No commit mixes the two.
- **Drift-guard scope:** excludes the 12 `LEGACY_UNSURFACED` names (verbatim in Global Constraints), so the guard is green after Task 1 yet still catches a future un-surfaced probe.
- **Type consistency:** `services_for(mode)->list[str]`, `require_proxy_ready(bool)->None` (raises `EgressError`), `ensure_container(mode="off")->bool` match between Task 4's Interfaces, its tests, and Task 5's consumption. `plan_egress(...).container == SCAN_CONTAINER` matches the wrapper change and the flipped test.
- **Append-only proof:** Task 1 Step 8 + Task 2 Step 5 re-run `test_recon_skills_extraction.py`, which asserts pre-existing markers survive.
- **Live-only residue:** only Task 6 Step 2 needs docker; everything else is deterministic and offline.
