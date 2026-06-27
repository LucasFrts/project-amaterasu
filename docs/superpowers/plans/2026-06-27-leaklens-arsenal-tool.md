# leaklens as an amaterasu Arsenal Tool — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `leaklens` (Apache-2.0 Go binary) to amaterasu's arsenal as a scope-safe, egress-aware **secrets scanner with crawl + source-map recovery**, callable via `python3 -m amaterasu.arsenal.runner run leaklens`.

**Architecture:** leaklens is a self-contained Go binary. It plugs into amaterasu's existing tool pipeline with **zero new framework code**: one `tools.yaml` registry entry (so the scope gate, egress planner, and runner handle it like any other tool), a tiny deterministic parser that turns its JSON match output into amaterasu's surface, a multi-stage Docker build that bakes the binary into the Kali container, and a regenerated tool-card. It is wired into the `recon-leak-hunting` skill.

**Tech Stack:** Python 3 (registry/runner/parser/tests, pytest), Go (leaklens build, via a `golang` Docker build stage), Docker (Kali arsenal container), YAML (registry).

## Global Constraints

- **Additive only.** Never overwrite an existing skill/tool/test. Enrich by appending a clearly-marked section. (spec §2)
- **Deterministic code; injectable deps.** The parser is a pure function with unit tests; no LLM. (CLAUDE.md design philosophy)
- **Egress fail-closed.** leaklens makes outbound HTTP(S) requests → it MUST honor amaterasu's `--egress` gate. It is a **Go** binary: `proxychains` (LD_PRELOAD) does NOT intercept Go's raw syscalls, so proxy egress works via `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` env (Go `net/http` + Katana honor these). Therefore `raw_syn: false`, `ignores_proxy_env: false`. (CLAUDE.md egress; arsenal/egress/wrapper.py)
- **No out-of-scope / third-party traffic.** Never enable `--validate` (sends secrets to source APIs), `--js-intel-npm-check` (hits npm registry), or `--crawl-headless` (Chrome bypasses Go env-proxy). (leaklens cmd/leaklens/scan.go)
- **Tests run from INSIDE the repo:** `python3 -m pytest arsenal/tests/...` — `conftest.py` roots imports; no `PYTHONPATH`. (CLAUDE.md)
- **Attribution:** the registry entry and skill section carry a `leaklens (Apache-2.0, github.com/dinosn/leaklens)` source line. License finalization is deferred per user but attribution is included now.

## Known limitation locked into this plan (scope boundary)

The integration spec (§3.B) wanted leaklens' **JS-intel artifacts (endpoints, subdomains, cloud URLs)** to feed amaterasu's recon surface. **Verified in leaklens source (`cmd/leaklens/scan.go`):** JS-intel artifacts are printed **only in `human` format, inline** (`if inlineHuman`); `--format json` emits **secret matches only** (`outputMatches` → JSON array of `types.Match`), and `--quiet` suppresses output entirely. There is no JSON path for endpoints/subdomains today.

Decision: **this plan integrates leaklens as a secrets scanner with source-map recovery** (its core strength, and a real upgrade over amaterasu's current JS mining). The endpoints/subdomains recon-feed is **deferred** — it requires either an upstream leaklens PR adding JSON js-intel output, or a fragile human-output parser. Documented in Task 6, not built here. `--js-intel` IS passed because it makes leaklens rescan source-map-recovered sources for **secrets** (boosts secret recall), independent of the artifact output.

---

## File Structure

| File | Responsibility | Action |
|---|---|---|
| `arsenal/tools.yaml` | curated tool registry | Modify — add `leaklens` entry |
| `arsenal/tests/test_registry.py` | registry validation tests | Modify — assert leaklens registered + egress-safe defaults |
| `arsenal/tests/test_egress_wrapper.py` | egress planner tests | Modify — assert leaklens proxy uses env, not proxychains |
| `arsenal/leaklens_intel.py` | parse leaklens JSON matches → amaterasu surface | Create |
| `arsenal/tests/test_leaklens_intel.py` | parser unit tests | Create |
| `arsenal/docker/Dockerfile` | Kali arsenal image | Modify — multi-stage Go build + COPY binary |
| `arsenal/tool-cards/leaklens.md` | generated tool card | Create (via `tool_cards.generate()`) |
| `arsenal/tests/test_tool_cards.py` | tool-card tests | Modify — assert leaklens card generated |
| `arsenal/skills/recon-leak-hunting/SKILL.md` | recon-leak skill | Modify — append leaklens section (ENRICH) |

---

## Task 1: Register `leaklens` in the tool registry

**Files:**
- Modify: `arsenal/tools.yaml` (append one entry under `tools:`)
- Test: `arsenal/tests/test_registry.py`

**Interfaces:**
- Consumes: `load_registry()`, `index_by_name()`, `validate_registry()` from `amaterasu.arsenal.registry`.
- Produces: a registry tool dict named `"leaklens"` with `category: js`, `safety: passive`, `output: json`, `engine: kali`, `raw_syn: false`, `ignores_proxy_env: false`, `requires_confirmation: false`, and a `{target}` placeholder in `invoke`. Tasks 2, 3, 5 rely on this entry existing.

- [ ] **Step 1: Write the failing test**

Add to `arsenal/tests/test_registry.py`:

```python
def test_leaklens_registered_and_egress_safe():
    from amaterasu.arsenal.registry import load_registry, index_by_name, validate_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "leaklens" in idx, "leaklens not registered in tools.yaml"
    t = idx["leaklens"]
    # secrets scanner over a live crawl
    assert t["category"] == "js"
    assert t["safety"] == "passive"
    assert t["output"] == "json"
    assert t["engine"] == "kali"
    assert "{target}" in t["invoke"]
    # egress safety: Go binary -> proxychains can't catch it; must route via env
    assert t.get("raw_syn") is False
    assert t.get("ignores_proxy_env") is False
    # must NOT send out-of-scope / third-party / secret-exfil traffic by default
    inv = t["invoke"]
    assert "--validate" not in inv
    assert "--js-intel-npm-check" not in inv
    assert "--crawl-headless" not in inv
    assert "--no-update-check" in inv          # no outbound GitHub version ping
    # whole registry still valid after the addition
    assert validate_registry(tools) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_registry.py::test_leaklens_registered_and_egress_safe -v`
Expected: FAIL — `assert "leaklens" in idx`.

- [ ] **Step 3: Add the registry entry**

Append under the `tools:` list in `arsenal/tools.yaml` (match the 2-space indent of existing entries):

```yaml
  # leaklens (Apache-2.0, github.com/dinosn/leaklens) — web-aware secrets scanner.
  - name: leaklens
    category: js
    engine: kali
    invoke: "leaklens scan {target} --crawl --js-intel --format json --output :memory: --no-update-check"
    target_arg: target
    scope_required: true
    safety: passive
    output: json
    requires_confirmation: false
    raw_syn: false
    ignores_proxy_env: false
    when_to_use: "On a live in-scope web app: crawl its pages + JS bundles and scan for leaked secrets, recovering and rescanning inline source-map sources (catches secrets minified bundles hide)."
    what_for: "A JSON list of secret matches (rule, value location, validation status) grounded in the live app + its recovered original sources."
    avoid_when: "Not a vuln scanner. Keep --validate and --js-intel-npm-check OFF in scope (they send secrets/third-party traffic). For an endpoint/URL map use katana; for historical URLs use gau."
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_registry.py -v`
Expected: PASS (new test green; existing registry tests, incl. `test_httpx_fp_registered_and_registry_valid`, still green).

- [ ] **Step 5: Commit**

```bash
git add arsenal/tools.yaml arsenal/tests/test_registry.py
git commit -m "feat(arsenal): register leaklens as a scope-safe secrets-scanner tool"
```

---

## Task 2: Verify egress proxy routes leaklens via env (Go-binary gotcha)

**Files:**
- Test: `arsenal/tests/test_egress_wrapper.py`

**Interfaces:**
- Consumes: `plan_egress(tool, parts, mode, *, main_container)` from `amaterasu.arsenal.egress.wrapper`; `PROXY_URL` from `amaterasu.arsenal.egress.config`; `CONTAINER` from `amaterasu.arsenal.config`; the `leaklens` registry entry from Task 1.
- Produces: a regression test pinning that leaklens egress is correct. No production code — the existing planner already does the right thing *given Task 1's flags*; this test guards against a future edit flipping `ignores_proxy_env`/`raw_syn` and silently leaking the real IP.

- [ ] **Step 1: Write the failing test**

Add to `arsenal/tests/test_egress_wrapper.py`:

```python
def test_leaklens_proxy_uses_env_not_proxychains():
    from amaterasu.arsenal.registry import load_registry, index_by_name
    from amaterasu.arsenal.egress.wrapper import plan_egress
    from amaterasu.arsenal.egress.config import PROXY_URL
    from amaterasu.arsenal.config import CONTAINER

    tool = index_by_name(load_registry())["leaklens"]
    argv = ["leaklens", "scan", "https://app.example.com", "--crawl"]
    plan = plan_egress(tool, argv, "proxy", main_container=CONTAINER)

    # Go binaries ignore LD_PRELOAD -> proxychains can't wrap them.
    assert plan.argv[0] != "proxychains4"
    assert plan.argv == argv
    # Traffic is forced through the pool via env vars (Go net/http honors these).
    assert plan.env.get("HTTP_PROXY") == PROXY_URL
    assert plan.env.get("HTTPS_PROXY") == PROXY_URL
    assert plan.env.get("ALL_PROXY") == PROXY_URL
    assert plan.container == CONTAINER
```

- [ ] **Step 2: Run test to verify it passes immediately (guard test)**

Run: `python3 -m pytest arsenal/tests/test_egress_wrapper.py::test_leaklens_proxy_uses_env_not_proxychains -v`
Expected: PASS — confirms Task 1's flags produce env-based egress. (If it FAILS, Task 1's `ignores_proxy_env`/`raw_syn` are wrong — fix the registry entry, do NOT edit the planner.)

- [ ] **Step 3: Run the full egress suite**

Run: `python3 -m pytest arsenal/tests/test_egress_wrapper.py -v`
Expected: PASS (all existing egress wrapper tests still green).

- [ ] **Step 4: Commit**

```bash
git add arsenal/tests/test_egress_wrapper.py
git commit -m "test(arsenal): pin leaklens egress to env-proxy (Go ignores proxychains)"
```

---

## Task 3: Deterministic parser — leaklens JSON matches → amaterasu surface

**Files:**
- Create: `arsenal/leaklens_intel.py`
- Test: `arsenal/tests/test_leaklens_intel.py`

**Interfaces:**
- Consumes: leaklens stdout — a JSON array of `types.Match` objects. Verified schema (`leaklens/pkg/types/match.go`, marshaled with Go field names, no snake_case tags except `validation_result`): each element has `RuleID` (str, e.g. `"np.aws.1"`), `RuleName` (str, e.g. `"AWS API Key"`), `BlobID`, `Location`, `Snippet`, and optional `validation_result` (object with a `Status` field).
- Produces: `parse_secret_findings(stdout: str) -> list[dict]` returning, per match, `{"rule_id": str, "rule_name": str, "validated": bool}`. `validated` is True only when `validation_result.Status` is a confirmed-active status (`"Active"`/`"Confirmed"`/`"Valid"`, case-insensitive). Tolerant: empty/whitespace/non-JSON input → `[]`. This is the consumable amaterasu surface for later recon/triage wiring.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_leaklens_intel.py`:

```python
from amaterasu.arsenal.leaklens_intel import parse_secret_findings


def test_empty_or_blank_input_returns_empty():
    assert parse_secret_findings("") == []
    assert parse_secret_findings("   \n ") == []


def test_non_json_input_returns_empty():
    assert parse_secret_findings("warning: something went wrong") == []


def test_parses_rule_id_and_name():
    raw = """[
      {"RuleID": "np.aws.1", "RuleName": "AWS API Key", "BlobID": "abc"},
      {"RuleID": "np.gh.1", "RuleName": "GitHub PAT", "BlobID": "def"}
    ]"""
    out = parse_secret_findings(raw)
    assert out == [
        {"rule_id": "np.aws.1", "rule_name": "AWS API Key", "validated": False},
        {"rule_id": "np.gh.1", "rule_name": "GitHub PAT", "validated": False},
    ]


def test_validation_status_active_marks_validated():
    raw = """[
      {"RuleID": "np.aws.1", "RuleName": "AWS API Key",
       "validation_result": {"Status": "Active"}},
      {"RuleID": "np.gh.1", "RuleName": "GitHub PAT",
       "validation_result": {"Status": "Inactive"}}
    ]"""
    out = parse_secret_findings(raw)
    assert out[0]["validated"] is True
    assert out[1]["validated"] is False


def test_missing_rule_fields_are_skipped():
    raw = '[{"BlobID": "abc"}, {"RuleID": "np.x.1", "RuleName": "X"}]'
    out = parse_secret_findings(raw)
    assert out == [{"rule_id": "np.x.1", "rule_name": "X", "validated": False}]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_leaklens_intel.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.arsenal.leaklens_intel`.

- [ ] **Step 3: Write the parser**

Create `arsenal/leaklens_intel.py`:

```python
"""Parse leaklens `--format json` output (a JSON array of types.Match) into the
secret-finding surface amaterasu consumes. Pure + tolerant: malformed or empty
input yields an empty surface (the runner already reports exit code/stderr).

Source: leaklens (Apache-2.0, github.com/dinosn/leaklens), pkg/types/match.go.
"""
from __future__ import annotations

import json

# leaklens validation_result.Status values that mean the secret is live.
_ACTIVE_STATUSES = {"active", "confirmed", "valid"}


def parse_secret_findings(stdout: str) -> list[dict]:
    if not stdout or not stdout.strip():
        return []
    try:
        matches = json.loads(stdout)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(matches, list):
        return []

    findings: list[dict] = []
    for m in matches:
        if not isinstance(m, dict):
            continue
        rule_id = m.get("RuleID")
        rule_name = m.get("RuleName")
        if not rule_id or not rule_name:
            continue
        vr = m.get("validation_result") or {}
        status = str(vr.get("Status", "")).lower() if isinstance(vr, dict) else ""
        findings.append({
            "rule_id": rule_id,
            "rule_name": rule_name,
            "validated": status in _ACTIVE_STATUSES,
        })
    return findings
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_leaklens_intel.py -v`
Expected: PASS (all 5 tests).

- [ ] **Step 5: Commit**

```bash
git add arsenal/leaklens_intel.py arsenal/tests/test_leaklens_intel.py
git commit -m "feat(arsenal): parse leaklens JSON matches into secret-finding surface"
```

---

## Task 4: Bake the leaklens binary into the Kali arsenal image

**Files:**
- Modify: `arsenal/docker/Dockerfile`

**Interfaces:**
- Consumes: the existing base image `bugbounty-toolkit:latest` and final-stage `FROM`.
- Produces: a `leaklens` binary on `PATH` inside the `amaterasu-arsenal` container, discoverable by `runner doctor` (`which leaklens`).

This task's deliverable is verified by an image build + container exec, not a unit test (it provisions a binary, not Python logic).

- [ ] **Step 1: Add a Go build stage + COPY to the Dockerfile**

Edit `arsenal/docker/Dockerfile`. Add the build stage **above** the existing `FROM bugbounty-toolkit:latest` line:

```dockerfile
# --- leaklens build stage (Apache-2.0, github.com/dinosn/leaklens) ---
# Pure-Go install (no vectorscan/CGO) so it links cleanly and needs no native
# deps in the final Kali image.
FROM golang:1.22-bookworm AS leaklens-build
ENV CGO_ENABLED=0
RUN go install github.com/dinosn/leaklens/cmd/leaklens@main
```

Then, in the final stage (after the `FROM bugbounty-toolkit:latest` line), add a COPY near the other tool installs:

```dockerfile
# leaklens binary from the build stage (no Go toolchain in the final image)
COPY --from=leaklens-build /go/bin/leaklens /usr/local/bin/leaklens
```

- [ ] **Step 2: Build the image**

Run: `docker compose -f arsenal/docker/docker-compose.yml build`
Expected: build succeeds; the `leaklens-build` stage runs `go install` and the COPY places the binary. (Build needs network for `go install`.)

- [ ] **Step 3: Verify the binary is present and runnable in the container**

Run:
```bash
python3 -m amaterasu.arsenal.runner doctor
```
Expected: `container amaterasu-arsenal: UP` and leaklens is NOT in the "missing" list.

Then confirm it executes:
```bash
docker exec amaterasu-arsenal leaklens version
```
Expected: prints a leaklens version line, exit 0.

- [ ] **Step 4: Commit**

```bash
git add arsenal/docker/Dockerfile
git commit -m "build(arsenal): install leaklens binary in the Kali arsenal image"
```

---

## Task 5: Regenerate tool-cards so leaklens is RAG-discoverable

**Files:**
- Create (generated): `arsenal/tool-cards/leaklens.md`
- Test: `arsenal/tests/test_tool_cards.py`

**Interfaces:**
- Consumes: `render_card(tool)` / `generate()` from `amaterasu.arsenal.tool_cards`; the Task 1 registry entry.
- Produces: `arsenal/tool-cards/leaklens.md` with `impact_tier: 3` (category `js` is a recon category) and the registry's usage text, so `rag_search` can surface leaklens.

- [ ] **Step 1: Write the failing test**

Add to `arsenal/tests/test_tool_cards.py`:

```python
def test_leaklens_card_renders_with_recon_tier():
    from amaterasu.arsenal.registry import load_registry, index_by_name
    from amaterasu.arsenal.tool_cards import render_card, card_tier
    tool = index_by_name(load_registry())["leaklens"]
    assert card_tier(tool) == 3                      # js is a recon category
    card = render_card(tool)
    assert "name: leaklens" in card
    assert "doc_id: tool-leaklens" in card
    assert "impact_tier: 3" in card
    assert "leaklens scan {target}" in card          # invoke line present
```

- [ ] **Step 2: Run test to verify it fails or passes**

Run: `python3 -m pytest arsenal/tests/test_tool_cards.py::test_leaklens_card_renders_with_recon_tier -v`
Expected: PASS (render is pure over the registry entry from Task 1). If FAIL, re-check Task 1's `category: js`.

- [ ] **Step 3: Regenerate the card files on disk**

Run: `python3 -m amaterasu.arsenal.tool_cards`
Expected: `Wrote N tool cards -> .../arsenal/tool-cards` (N = registry size, now including leaklens).

- [ ] **Step 4: Verify the card file exists**

Run: `git status --porcelain arsenal/tool-cards/leaklens.md`
Expected: shows the new file `?? arsenal/tool-cards/leaklens.md` (or `A` once staged).

- [ ] **Step 5: Commit**

```bash
git add arsenal/tool-cards/leaklens.md arsenal/tests/test_tool_cards.py
git commit -m "feat(arsenal): generate leaklens tool-card for RAG discovery"
```

---

## Task 6: Enrich the `recon-leak-hunting` skill with leaklens (append-only)

**Files:**
- Modify: `arsenal/skills/recon-leak-hunting/SKILL.md` (append a section; do not edit existing content)

**Interfaces:**
- Consumes: nothing at runtime — this is skill prose ingested into RAG.
- Produces: a `## Tool: leaklens` section documenting the invoke, the egress requirement, the safety flags to keep off, and the deferred endpoints/subdomains limitation.

- [ ] **Step 1: Append the section to the skill**

Append to the END of `arsenal/skills/recon-leak-hunting/SKILL.md` (verbatim, do not modify any existing lines):

```markdown
## Tool: leaklens (secrets + source-map recovery)

> Source: leaklens (Apache-2.0, github.com/dinosn/leaklens). Field techniques (bb context).

When mining a live in-scope web app for leaked secrets, prefer `leaklens` over a
plain JS grep: it crawls the app, follows JS bundles, and — crucially — recovers
and rescans **inline source-map sources**, catching secrets that minified bundles
hide.

Run it through the runner so the scope gate and egress mesh apply:

```bash
python3 -m amaterasu.arsenal.runner run leaklens \
    --target https://app.in-scope.example.com --egress proxy
```

- **Egress:** leaklens is a Go binary, so proxychains cannot wrap it; the runner
  routes it through the pool via `HTTP_PROXY`/`HTTPS_PROXY` env (Go honors these).
  Always pass `--egress proxy` (recon) — never run it bare against a real target.
- **Keep OFF in scope:** `--validate` (ships secrets to third-party source APIs),
  `--js-intel-npm-check` (hits the npm registry), `--crawl-headless` (Chrome
  bypasses the env proxy). The registry invoke already omits these.
- **Output:** a JSON array of secret matches; parse with
  `amaterasu.arsenal.leaklens_intel.parse_secret_findings`.

**Deferred:** leaklens' JS-intel **artifacts** (endpoints, subdomains, cloud URLs)
are currently emitted only in `human` format, not JSON, so they are NOT yet fed
into amaterasu's recon surface. Re-enable once leaklens gains JSON js-intel output
(upstream PR) or a dedicated human-output parser is added.
```

- [ ] **Step 2: Verify the marker is present**

Run: `grep -c "Tool: leaklens" arsenal/skills/recon-leak-hunting/SKILL.md`
Expected: `1`.

- [ ] **Step 3: Verify nothing above was changed**

Run: `git diff --stat arsenal/skills/recon-leak-hunting/SKILL.md`
Expected: insertions only, `0` deletions.

- [ ] **Step 4: Commit**

```bash
git add arsenal/skills/recon-leak-hunting/SKILL.md
git commit -m "docs(arsenal): enrich recon-leak-hunting skill with leaklens usage"
```

---

## Final verification

- [ ] **Run the full arsenal suite**

Run: `python3 -m pytest arsenal/tests -v`
Expected: all green (new tests in test_registry, test_egress_wrapper, test_leaklens_intel, test_tool_cards + all pre-existing).

- [ ] **Smoke-test the tool end-to-end against an in-scope target (manual)**

Run (substitute a real in-scope host + its scope dir):
```bash
python3 -m amaterasu.arsenal.runner run leaklens \
    --target https://app.in-scope.example.com --scope targets/<apex> --egress proxy
```
Expected: `ran=True scope_ok=True`, exit 0, JSON array (possibly `[]`) on stdout. An out-of-scope target must print `OUT OF SCOPE` and `ran=False`.

---

## Self-Review (completed against the spec)

- **Spec coverage:** §3.B (leaklens as arsenal tool, tool-card, egress-aware, recon-leak wiring) → Tasks 1–6. §2 additive rule → Task 6 is append-only (Step 3 asserts 0 deletions). §6 attribution → registry comment + skill source line. §6 egress discipline → Tasks 1–2. The §3.B "JS-intel feeds recon surface" item is **explicitly deferred** with a verified source-level reason (leaklens emits artifacts in human format only); the deterministic parser (Task 3) delivers the available surface (secrets) and is the seam for the deferred artifact feed.
- **Placeholder scan:** none — every code/test/command step contains literal content.
- **Type consistency:** `parse_secret_findings(stdout) -> list[dict]` with keys `rule_id`/`rule_name`/`validated` is defined in Task 3 and used consistently in its tests and the skill doc. Registry field names (`raw_syn`, `ignores_proxy_env`, `category: js`) match across Tasks 1, 2, 5.

## Out of scope (separate plans — spec §4 sequencing items 2–5)

recon-skills extraction (skills + methodology RAG + sector intel), hexstrike cherry-pick (tool wrappers + CVE matcher + heuristics), and Arsenal payload corpus each get their own plan. This plan is item 1 only.
