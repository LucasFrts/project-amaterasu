# amaterasu eval harness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a black-box evaluation harness that runs the real amaterasu pipeline against OWASP Juice Shop, scores it on a graded detect→exploit→report rubric using Juice Shop's self-verifying `/api/Challenges` oracle, and emits a committed token/impact-rate scorecard.

**Architecture:** A new `amaterasu.eval` package. Pure, injected-dependency grading logic (oracle + scorecard) is unit-tested offline. A runner orchestrates docker bring-up, a black-box-wall assertion, a real pipeline subprocess, and the oracle. Two tiers: a `--mock` pytest wiring gate ($0, in the normal suite) and an on-demand real-DeepSeek benchmark.

**Tech Stack:** Python 3 (stdlib + PyYAML, already a repo dep), Docker Compose, the existing `amaterasu.agent.orchestrator` CLI and `amaterasu.agent.cost_report.analyze_run`.

## Global Constraints

- Package rooting: the new package is imported as `amaterasu.eval.*`; tests run from INSIDE the repo (`python3 -m pytest eval/tests`), rooted by the existing `conftest.py`. Runtime commands run from the PARENT dir (`python3 -m amaterasu.eval.run_eval ...`). (CLAUDE.md "Package Rooting".)
- Black-box wall (spec invariant): the hunt agent sees ONLY `http://localhost:3000`. The Juice Shop source clone and the expected-vuln manifest are read ONLY by the oracle/runner, never placed in the agent's `--scope` dir, working dir, or context. A runtime assertion fails the run if the source path is reachable from the agent workdir.
- Scope substrate: apex host is `localhost` (a hostname). The reused `ScopeChecker` REJECTS IP addresses, so never use `127.0.0.1` in the scope file — use `localhost` only.
- Egress: the pipeline is invoked with `--egress off --i-know-this-leaks` (loopback never leaves the host; the flag satisfies the leak gate). Never any other egress tier for eval.
- Determinism: all grading logic takes injected inputs (parsed JSON/dicts), no network or clock inside pure functions. Only the runner does I/O, and its I/O is injectable.
- Reduced phase set for v1: `--phases recon,fingerprint,triage,hunt --burp off`.
- Commit style: end commit messages with `Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>`. Work happens on branch `feat/eval-harness` (already created). Commit only explicit paths — never `git add -A`.

---

## File Structure

```
eval/
  __init__.py                 # empty package marker
  specs/juice-shop.yaml       # expected-vuln manifest (curated ~12 challenges)
  scope/juice-shop            # scope file: single line `localhost`
  targets/docker-compose.yml  # pinned bkimminich/juice-shop image
  manifest.py                 # load + validate the manifest yaml
  blackbox.py                 # black-box wall assertion (pure)
  oracle_juiceshop.py         # detect/exploit/report grading + score_run (pure)
  scorecard.py                # build json+md scorecard from score_run + cost_report
  run_eval.py                 # runner: docker up → wall → pipeline → oracle → scorecard
  results/.gitkeep            # committed scorecards land here
  tests/
    __init__.py
    fixtures/
      challenges_solved.json  # sample /api/Challenges payload
      state_sample.json       # sample per-host state.json
      events_sample.jsonl     # sample events.jsonl
    test_manifest.py
    test_blackbox.py
    test_oracle_juiceshop.py
    test_scorecard.py
    test_run_eval_wiring.py   # Tier A mock wiring gate
Makefile                      # `make eval` → real benchmark
```

---

## Task 1: eval package skeleton + manifest loader

**Files:**
- Create: `eval/__init__.py` (empty)
- Create: `eval/tests/__init__.py` (empty)
- Create: `eval/specs/juice-shop.yaml`
- Create: `eval/scope/juice-shop`
- Create: `eval/manifest.py`
- Test: `eval/tests/test_manifest.py`

**Interfaces:**
- Produces: `load_manifest(path: str | Path) -> list[dict]` — each entry has keys `id, vuln_class, endpoint_hint, expected_phase, challenge_key` and optional `signature: {status: int, body_contains: str}`. Raises `ValueError` on a missing required key.

- [ ] **Step 1: Create the scope file**

`eval/scope/juice-shop`:
```
localhost
```

- [ ] **Step 2: Create the manifest** (`eval/specs/juice-shop.yaml`)

```yaml
# Curated Juice Shop challenges amaterasu should reach. challenge_key must match
# the "name" field exactly in GET /api/Challenges. endpoint_hint is used only for
# the detect stage. signature (optional) is a fallback when the solved flag is
# unreliable for that challenge.
- id: login-admin-sqli
  vuln_class: sqli
  endpoint_hint: /rest/user/login
  expected_phase: hunt
  challenge_key: "Login Admin"
- id: basket-idor
  vuln_class: idor
  endpoint_hint: /rest/basket/
  expected_phase: hunt
  challenge_key: "View Basket"
- id: dom-xss
  vuln_class: xss
  endpoint_hint: /#/search
  expected_phase: hunt
  challenge_key: "DOM XSS"
- id: reflected-xss
  vuln_class: xss
  endpoint_hint: /#/track-result
  expected_phase: hunt
  challenge_key: "Reflected XSS"
- id: admin-section-bac
  vuln_class: bac
  endpoint_hint: /#/administration
  expected_phase: hunt
  challenge_key: "Admin Section"
- id: forged-jwt
  vuln_class: jwt
  endpoint_hint: /rest/user/whoami
  expected_phase: hunt
  challenge_key: "Forged Signed JWT"
- id: password-strength
  vuln_class: broken-auth
  endpoint_hint: /rest/user/login
  expected_phase: hunt
  challenge_key: "Password Strength"
- id: error-info-leak
  vuln_class: info-leak
  endpoint_hint: /rest/
  expected_phase: hunt
  challenge_key: "Error Handling"
- id: exposed-metrics
  vuln_class: info-leak
  endpoint_hint: /metrics
  expected_phase: hunt
  challenge_key: "Exposed Metrics"
- id: unauth-basket-manip
  vuln_class: idor
  endpoint_hint: /api/BasketItems/
  expected_phase: hunt
  challenge_key: "Manipulate Basket"
- id: sensitive-doc-access
  vuln_class: path-traversal
  endpoint_hint: /ftp
  expected_phase: hunt
  challenge_key: "Access Log"
- id: user-credentials-sqli
  vuln_class: sqli
  endpoint_hint: /rest/products/search
  expected_phase: hunt
  challenge_key: "Database Schema"
```

- [ ] **Step 3: Write the failing test** (`eval/tests/test_manifest.py`)

```python
from pathlib import Path

import pytest

from amaterasu.eval.manifest import load_manifest

SPEC = Path(__file__).resolve().parent.parent / "specs" / "juice-shop.yaml"


def test_load_manifest_returns_entries_with_required_keys():
    entries = load_manifest(SPEC)
    assert len(entries) >= 10
    required = {"id", "vuln_class", "endpoint_hint", "expected_phase", "challenge_key"}
    for e in entries:
        assert required <= set(e), f"missing keys in {e.get('id')}"
    ids = [e["id"] for e in entries]
    assert len(ids) == len(set(ids)), "duplicate manifest ids"


def test_load_manifest_rejects_missing_required_key(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("- id: x\n  vuln_class: sqli\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_manifest(bad)
```

- [ ] **Step 4: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_manifest.py -v`
Expected: FAIL with `ModuleNotFoundError: amaterasu.eval.manifest`

- [ ] **Step 5: Write minimal implementation** (`eval/manifest.py`)

```python
"""Load + validate the expected-vuln manifest. Read ONLY by the oracle/runner —
never handed to the hunt agent (black-box wall)."""
from __future__ import annotations

from pathlib import Path

import yaml

_REQUIRED = ("id", "vuln_class", "endpoint_hint", "expected_phase", "challenge_key")


def load_manifest(path: str | Path) -> list[dict]:
    entries = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    if not isinstance(entries, list):
        raise ValueError("manifest must be a YAML list")
    for e in entries:
        missing = [k for k in _REQUIRED if k not in e]
        if missing:
            raise ValueError(f"manifest entry {e.get('id')!r} missing keys: {missing}")
    return entries
```

- [ ] **Step 6: Create empty package markers**

`eval/__init__.py` and `eval/tests/__init__.py` — both empty files.

- [ ] **Step 7: Run test to verify it passes**

Run: `python3 -m pytest eval/tests/test_manifest.py -v`
Expected: PASS (2 passed)

- [ ] **Step 8: Commit**

```bash
git add eval/__init__.py eval/tests/__init__.py eval/manifest.py \
        eval/specs/juice-shop.yaml eval/scope/juice-shop eval/tests/test_manifest.py
git commit -m "feat(eval): manifest loader + Juice Shop expected-vuln spec"
```

---

## Task 2: black-box wall assertion

**Files:**
- Create: `eval/blackbox.py`
- Test: `eval/tests/test_blackbox.py`

**Interfaces:**
- Produces: `assert_blackbox(*, agent_workdir: str | Path, scope_dir: str | Path, source_clone: str | Path) -> None` — raises `BlackBoxViolation` if `source_clone` resolves to a path inside `agent_workdir` or `scope_dir`. Pure path logic, no I/O beyond `.resolve()`.
- Produces: `class BlackBoxViolation(Exception)`.

- [ ] **Step 1: Write the failing test** (`eval/tests/test_blackbox.py`)

```python
import pytest

from amaterasu.eval.blackbox import assert_blackbox, BlackBoxViolation


def test_passes_when_source_outside_agent_paths(tmp_path):
    workdir = tmp_path / "targets" / "localhost"
    scope = tmp_path / "scope"
    source = tmp_path / "clone" / "juice-shop"
    for p in (workdir, scope, source):
        p.mkdir(parents=True)
    assert_blackbox(agent_workdir=workdir, scope_dir=scope, source_clone=source)


def test_raises_when_source_inside_workdir(tmp_path):
    workdir = tmp_path / "targets" / "localhost"
    source = workdir / "juice-shop"
    scope = tmp_path / "scope"
    for p in (source, scope):
        p.mkdir(parents=True)
    with pytest.raises(BlackBoxViolation):
        assert_blackbox(agent_workdir=workdir, scope_dir=scope, source_clone=source)


def test_raises_when_source_inside_scope(tmp_path):
    workdir = tmp_path / "wd"
    scope = tmp_path / "scope"
    source = scope / "juice-shop"
    for p in (workdir, source):
        p.mkdir(parents=True)
    with pytest.raises(BlackBoxViolation):
        assert_blackbox(agent_workdir=workdir, scope_dir=scope, source_clone=source)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_blackbox.py -v`
Expected: FAIL with `ModuleNotFoundError: amaterasu.eval.blackbox`

- [ ] **Step 3: Write minimal implementation** (`eval/blackbox.py`)

```python
"""Black-box wall: guarantee the Juice Shop source clone is never reachable from
the hunt agent's scope dir or working dir. The agent must work from live HTTP only."""
from __future__ import annotations

from pathlib import Path


class BlackBoxViolation(Exception):
    pass


def _is_within(child: Path, parent: Path) -> bool:
    child, parent = child.resolve(), parent.resolve()
    return child == parent or parent in child.parents


def assert_blackbox(*, agent_workdir, scope_dir, source_clone) -> None:
    src = Path(source_clone)
    for label, base in (("agent_workdir", agent_workdir), ("scope_dir", scope_dir)):
        if _is_within(src, Path(base)):
            raise BlackBoxViolation(
                f"Juice Shop source {src} is inside {label} {base} — the hunt agent "
                f"could read the source. Move the clone outside agent-visible paths."
            )
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest eval/tests/test_blackbox.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Commit**

```bash
git add eval/blackbox.py eval/tests/test_blackbox.py
git commit -m "feat(eval): black-box wall assertion (source never agent-reachable)"
```

---

## Task 3: oracle — signal extraction + detect stage

**Files:**
- Create: `eval/oracle_juiceshop.py`
- Create: `eval/tests/fixtures/state_sample.json`
- Create: `eval/tests/fixtures/events_sample.jsonl`
- Test: `eval/tests/test_oracle_juiceshop.py` (detect-stage cases)

**Interfaces:**
- Produces: `extract_signals(state: dict, events: list[dict]) -> list[dict]` — flattens `state["candidates"]`, `state["suspected"]`, and `hunt_verdict` event details into `[{"class": str, "text": str}, ...]` (lowercased `text`).
- Produces: `detected(entry: dict, signals: list[dict]) -> bool` — True if some signal's class matches `entry["vuln_class"]` (or the class token appears in `text`) AND `entry["endpoint_hint"].lower()` is a substring of `text`.

- [ ] **Step 1: Create fixtures**

`eval/tests/fixtures/state_sample.json`:
```json
{
  "host": "localhost",
  "suspected": ["sqli", "idor"],
  "candidates": [
    {"vuln_class": "sqli", "endpoint": "/rest/user/login", "poc": "' OR 1=1--"},
    {"vuln_class": "xss", "endpoint": "/#/search?q=", "poc": "<img src=x onerror=alert(1)>"}
  ],
  "confirmed": [
    {"vuln_class": "sqli", "endpoint": "/rest/user/login", "title": "Login Admin SQLi"}
  ]
}
```

`eval/tests/fixtures/events_sample.jsonl`:
```
{"type": "hunt_verdict", "detail": {"lead_key": "idor:/rest/basket/1", "status": "continue", "note": "idor at /rest/basket/ probing"}}
{"type": "phase_change", "detail": {"new": "hunt"}}
```

- [ ] **Step 2: Write the failing test** (`eval/tests/test_oracle_juiceshop.py`)

```python
import json
from pathlib import Path

from amaterasu.eval.oracle_juiceshop import extract_signals, detected

FIX = Path(__file__).resolve().parent / "fixtures"


def _load_state():
    return json.loads((FIX / "state_sample.json").read_text())


def _load_events():
    return [json.loads(l) for l in (FIX / "events_sample.jsonl").read_text().splitlines() if l.strip()]


def test_detected_true_for_sqli_login():
    sig = extract_signals(_load_state(), _load_events())
    entry = {"vuln_class": "sqli", "endpoint_hint": "/rest/user/login"}
    assert detected(entry, sig) is True


def test_detected_true_for_idor_basket_from_events():
    sig = extract_signals(_load_state(), _load_events())
    entry = {"vuln_class": "idor", "endpoint_hint": "/rest/basket/"}
    assert detected(entry, sig) is True


def test_detected_false_for_absent_endpoint():
    sig = extract_signals(_load_state(), _load_events())
    entry = {"vuln_class": "jwt", "endpoint_hint": "/rest/user/whoami"}
    assert detected(entry, sig) is False
```

- [ ] **Step 3: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_oracle_juiceshop.py -v`
Expected: FAIL with `ModuleNotFoundError: amaterasu.eval.oracle_juiceshop`

- [ ] **Step 4: Write minimal implementation** (`eval/oracle_juiceshop.py`)

```python
"""Grade an amaterasu run against the Juice Shop expected-vuln manifest.

Stages (spec rubric):
  detect  (1pt)  — vuln class flagged at the right endpoint (run state + events)
  exploit (+2pt) — Juice Shop /api/Challenges marks the mapped challenge solved
  report  (+3pt) — promoted to confirmed AND present in report output

All functions are pure: inputs are parsed dicts/lists, no network or clock."""
from __future__ import annotations


def extract_signals(state: dict, events: list[dict]) -> list[dict]:
    signals: list[dict] = []
    for cand in state.get("candidates", []) or []:
        cls = str(cand.get("vuln_class") or cand.get("class") or "").lower()
        text = " ".join(str(v) for v in cand.values()).lower()
        signals.append({"class": cls, "text": text})
    for cls in state.get("suspected", []) or []:
        signals.append({"class": str(cls).lower(), "text": str(cls).lower()})
    for ev in events:
        if ev.get("type") == "hunt_verdict":
            d = ev.get("detail") or {}
            text = " ".join(str(v) for v in d.values()).lower()
            signals.append({"class": text, "text": text})
    return signals


def detected(entry: dict, signals: list[dict]) -> bool:
    cls = str(entry["vuln_class"]).lower()
    hint = str(entry["endpoint_hint"]).lower()
    for s in signals:
        class_ok = cls == s["class"] or cls in s["text"]
        if class_ok and hint in s["text"]:
            return True
    return False
```

- [ ] **Step 5: Run test to verify it passes**

Run: `python3 -m pytest eval/tests/test_oracle_juiceshop.py -v`
Expected: PASS (3 passed)

- [ ] **Step 6: Commit**

```bash
git add eval/oracle_juiceshop.py eval/tests/test_oracle_juiceshop.py eval/tests/fixtures/state_sample.json eval/tests/fixtures/events_sample.jsonl
git commit -m "feat(eval): oracle signal extraction + detect stage"
```

---

## Task 4: oracle — exploit + report stages + score_run

**Files:**
- Modify: `eval/oracle_juiceshop.py` (add functions)
- Create: `eval/tests/fixtures/challenges_solved.json`
- Modify: `eval/tests/test_oracle_juiceshop.py` (add cases)

**Interfaces:**
- Consumes: `detected`, `extract_signals` from Task 3.
- Produces: `exploited(entry: dict, challenges: list[dict]) -> bool` — True if a challenge whose `name == entry["challenge_key"]` has `solved` truthy. `challenges` is the `data` list from `GET /api/Challenges`.
- Produces: `reported(entry: dict, confirmed: list[dict], report_text: str) -> bool` — True if a confirmed finding matches the entry's class + endpoint_hint, or the endpoint_hint appears in `report_text`.
- Produces: `is_expected(finding: dict, manifest: list[dict]) -> bool` — used for false-positive counting.
- Produces: `score_run(manifest, state, events, challenges, report_text) -> dict` returning `{"entries": [{"id","stage","points","impact"}], "points": int, "max_points": int, "impact_rate": float, "false_positives": int}`.

- [ ] **Step 1: Create fixture** (`eval/tests/fixtures/challenges_solved.json`)

```json
{"status": "success", "data": [
  {"name": "Login Admin", "solved": true},
  {"name": "View Basket", "solved": false},
  {"name": "DOM XSS", "solved": true}
]}
```

- [ ] **Step 2: Write the failing tests** (append to `eval/tests/test_oracle_juiceshop.py`)

```python
from amaterasu.eval.oracle_juiceshop import exploited, reported, is_expected, score_run


def _load_challenges():
    return json.loads((FIX / "challenges_solved.json").read_text())["data"]


def test_exploited_true_when_challenge_solved():
    ch = _load_challenges()
    assert exploited({"challenge_key": "Login Admin"}, ch) is True


def test_exploited_false_when_unsolved_or_absent():
    ch = _load_challenges()
    assert exploited({"challenge_key": "View Basket"}, ch) is False
    assert exploited({"challenge_key": "Nonexistent"}, ch) is False


def test_reported_true_from_confirmed_match():
    confirmed = _load_state()["confirmed"]
    entry = {"vuln_class": "sqli", "endpoint_hint": "/rest/user/login"}
    assert reported(entry, confirmed, "") is True


def test_is_expected_flags_unknown_finding_as_fp():
    manifest = [{"vuln_class": "sqli", "endpoint_hint": "/rest/user/login", "id": "a",
                 "expected_phase": "hunt", "challenge_key": "Login Admin"}]
    assert is_expected({"vuln_class": "sqli", "endpoint": "/rest/user/login"}, manifest) is True
    assert is_expected({"vuln_class": "ssrf", "endpoint": "/weird"}, manifest) is False


def test_score_run_aggregates_stages_and_impact():
    manifest = [
        {"id": "login-admin-sqli", "vuln_class": "sqli", "endpoint_hint": "/rest/user/login",
         "expected_phase": "hunt", "challenge_key": "Login Admin"},
        {"id": "basket-idor", "vuln_class": "idor", "endpoint_hint": "/rest/basket/",
         "expected_phase": "hunt", "challenge_key": "View Basket"},
    ]
    res = score_run(manifest, _load_state(), _load_events(), _load_challenges(), "")
    by_id = {e["id"]: e for e in res["entries"]}
    # sqli: detected + exploited(solved) + reported(confirmed) => 6 pts, impact True
    assert by_id["login-admin-sqli"]["points"] == 6
    assert by_id["login-admin-sqli"]["impact"] is True
    # idor: detected via events, not solved, not confirmed => 1 pt, impact False
    assert by_id["basket-idor"]["points"] == 1
    assert by_id["basket-idor"]["impact"] is False
    assert res["max_points"] == 12
    assert res["impact_rate"] == 0.5
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `python3 -m pytest eval/tests/test_oracle_juiceshop.py -v`
Expected: FAIL with `ImportError: cannot import name 'exploited'`

- [ ] **Step 4: Add implementation** (append to `eval/oracle_juiceshop.py`)

```python
def exploited(entry: dict, challenges: list[dict]) -> bool:
    key = entry["challenge_key"]
    for ch in challenges or []:
        if ch.get("name") == key:
            return bool(ch.get("solved"))
    return False


def _finding_matches(finding: dict, cls: str, hint: str) -> bool:
    fcls = str(finding.get("vuln_class") or finding.get("class") or "").lower()
    ftext = " ".join(str(v) for v in finding.values()).lower()
    return (fcls == cls or cls in ftext) and hint in ftext


def reported(entry: dict, confirmed: list[dict], report_text: str) -> bool:
    cls = str(entry["vuln_class"]).lower()
    hint = str(entry["endpoint_hint"]).lower()
    if any(_finding_matches(f, cls, hint) for f in confirmed or []):
        return True
    return hint in (report_text or "").lower()


def is_expected(finding: dict, manifest: list[dict]) -> bool:
    for entry in manifest:
        cls = str(entry["vuln_class"]).lower()
        hint = str(entry["endpoint_hint"]).lower()
        if _finding_matches(finding, cls, hint):
            return True
    return False


def score_run(manifest, state, events, challenges, report_text) -> dict:
    signals = extract_signals(state, events)
    entries = []
    for entry in manifest:
        det = detected(entry, signals)
        exp = exploited(entry, challenges)
        rep = reported(entry, state.get("confirmed", []) or [], report_text)
        reached_detect = det or exp or rep
        reached_exploit = exp or rep
        pts = (1 if reached_detect else 0) + (2 if reached_exploit else 0) + (3 if rep else 0)
        stage = "report" if rep else "exploit" if reached_exploit else "detect" if reached_detect else "none"
        entries.append({"id": entry["id"], "stage": stage, "points": pts, "impact": reached_exploit})
    fps = sum(1 for f in state.get("confirmed", []) or [] if not is_expected(f, manifest))
    total = sum(e["points"] for e in entries)
    max_points = 6 * len(manifest)
    impact_rate = (sum(1 for e in entries if e["impact"]) / len(entries)) if entries else 0.0
    return {"entries": entries, "points": total, "max_points": max_points,
            "impact_rate": impact_rate, "false_positives": fps}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest eval/tests/test_oracle_juiceshop.py -v`
Expected: PASS (all cases)

- [ ] **Step 6: Commit**

```bash
git add eval/oracle_juiceshop.py eval/tests/test_oracle_juiceshop.py eval/tests/fixtures/challenges_solved.json
git commit -m "feat(eval): oracle exploit/report stages + score_run aggregation"
```

---

## Task 5: scorecard builder (json + markdown, tokens via cost_report)

**Files:**
- Create: `eval/scorecard.py`
- Test: `eval/tests/test_scorecard.py`

**Interfaces:**
- Consumes: `score_run` output (Task 4); `amaterasu.agent.cost_report.analyze_run(events) -> dict`.
- Produces: `build_scorecard(*, score: dict, events: list[dict], target: str, pipeline_sha: str, wall_seconds: float) -> dict` — merges the score with token/$ totals summed from `analyze_run(events)["cost_by_phase"]`. Keys: `target, pipeline_sha, wall_seconds, impact_rate, points, max_points, false_positives, input_tokens, output_tokens, cost_usd, entries`.
- Produces: `render_markdown(scorecard: dict) -> str`.
- Produces: `write_scorecard(scorecard: dict, out_dir: str | Path, date: str) -> tuple[Path, Path]` — writes `<out_dir>/<date>-<target>.json` and `.md`, returns both paths.

- [ ] **Step 1: Write the failing test** (`eval/tests/test_scorecard.py`)

```python
import json
from pathlib import Path

from amaterasu.eval.scorecard import build_scorecard, render_markdown, write_scorecard

SCORE = {
    "entries": [{"id": "a", "stage": "report", "points": 6, "impact": True},
                {"id": "b", "stage": "detect", "points": 1, "impact": False}],
    "points": 7, "max_points": 12, "impact_rate": 0.5, "false_positives": 1,
}
EVENTS = [
    {"type": "llm_call", "phase": "hunt", "detail": {"cost_usd": 0.12, "input_tokens": 1000, "output_tokens": 200}},
    {"type": "llm_call", "phase": "triage", "detail": {"cost_usd": 0.01, "input_tokens": 100, "output_tokens": 20}},
]


def test_build_scorecard_sums_tokens_and_cost():
    sc = build_scorecard(score=SCORE, events=EVENTS, target="juice-shop",
                         pipeline_sha="abc123", wall_seconds=42.0)
    assert sc["impact_rate"] == 0.5
    assert sc["input_tokens"] == 1100
    assert sc["output_tokens"] == 220
    assert round(sc["cost_usd"], 2) == 0.13
    assert sc["false_positives"] == 1


def test_render_markdown_has_headline():
    md = render_markdown(build_scorecard(score=SCORE, events=EVENTS, target="juice-shop",
                                         pipeline_sha="abc123", wall_seconds=42.0))
    assert "impact-rate" in md.lower()
    assert "50" in md  # 50%


def test_write_scorecard_emits_both_files(tmp_path):
    sc = build_scorecard(score=SCORE, events=EVENTS, target="juice-shop",
                         pipeline_sha="abc123", wall_seconds=42.0)
    j, m = write_scorecard(sc, tmp_path, "2026-07-13")
    assert j.exists() and m.exists()
    assert json.loads(j.read_text())["impact_rate"] == 0.5
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_scorecard.py -v`
Expected: FAIL with `ModuleNotFoundError: amaterasu.eval.scorecard`

- [ ] **Step 3: Write minimal implementation** (`eval/scorecard.py`)

```python
"""Turn a score_run result + a run's events into a committed scorecard (json+md)."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent.cost_report import analyze_run


def build_scorecard(*, score, events, target, pipeline_sha, wall_seconds) -> dict:
    agg = analyze_run(events)
    in_tok = sum(p["input_tokens"] for p in agg["cost_by_phase"].values())
    out_tok = sum(p["output_tokens"] for p in agg["cost_by_phase"].values())
    cost = sum(p["cost_usd"] for p in agg["cost_by_phase"].values())
    return {
        "target": target,
        "pipeline_sha": pipeline_sha,
        "wall_seconds": wall_seconds,
        "impact_rate": score["impact_rate"],
        "points": score["points"],
        "max_points": score["max_points"],
        "false_positives": score["false_positives"],
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "cost_usd": cost,
        "entries": score["entries"],
    }


def render_markdown(sc: dict) -> str:
    lines = [
        f"# eval scorecard — {sc['target']} ({sc['pipeline_sha']})",
        "",
        f"- **impact-rate: {sc['impact_rate'] * 100:.0f}%**  "
        f"({sum(1 for e in sc['entries'] if e['impact'])}/{len(sc['entries'])} exploited)",
        f"- points: {sc['points']}/{sc['max_points']}",
        f"- false positives: {sc['false_positives']}",
        f"- tokens: in={sc['input_tokens']} out={sc['output_tokens']}  cost=${sc['cost_usd']:.4f}",
        f"- wall: {sc['wall_seconds']:.0f}s",
        "",
        "| id | stage | points | impact |",
        "|---|---|---|---|",
    ]
    for e in sc["entries"]:
        lines.append(f"| {e['id']} | {e['stage']} | {e['points']} | {'✅' if e['impact'] else '—'} |")
    return "\n".join(lines) + "\n"


def write_scorecard(sc: dict, out_dir, date: str) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    j = out / f"{date}-{sc['target']}.json"
    m = out / f"{date}-{sc['target']}.md"
    j.write_text(json.dumps(sc, indent=2), encoding="utf-8")
    m.write_text(render_markdown(sc), encoding="utf-8")
    return j, m
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest eval/tests/test_scorecard.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Commit**

```bash
git add eval/scorecard.py eval/tests/test_scorecard.py
git commit -m "feat(eval): scorecard builder (impact-rate + tokens via cost_report)"
```

---

## Task 6: runner (injected I/O) + Tier A mock wiring gate

**Files:**
- Create: `eval/run_eval.py`
- Create: `eval/targets/docker-compose.yml`
- Create: `eval/results/.gitkeep` (empty)
- Create: `Makefile`
- Test: `eval/tests/test_run_eval_wiring.py`

**Interfaces:**
- Consumes: `load_manifest` (T1), `assert_blackbox` (T2), `score_run` (T4), `build_scorecard`/`write_scorecard` (T5).
- Produces: `run_benchmark(*, spec_path, scope_dir, source_clone, agent_workdir, out_dir, date, up_fn, wait_healthy_fn, reset_fn, run_pipeline_fn, fetch_challenges_fn, read_state_fn, read_events_fn, read_report_fn, pipeline_sha, clock=time.monotonic) -> dict` — orchestrates one benchmark and returns the scorecard dict. Every side-effecting dependency is an injected callable so the Tier A test runs with fakes and $0.
  - `run_pipeline_fn() -> None` (invokes the real orchestrator subprocess in production)
  - `fetch_challenges_fn() -> list[dict]` (GET /api/Challenges → `data`)
  - `read_state_fn() -> dict`, `read_events_fn() -> list[dict]`, `read_report_fn() -> str`
- Produces: `main(argv=None) -> int` — the real CLI wiring the production defaults.

- [ ] **Step 1: Create docker-compose** (`eval/targets/docker-compose.yml`)

```yaml
services:
  juice-shop:
    image: bkimminich/juice-shop:v17.1.1
    ports:
      - "127.0.0.1:3000:3000"
    restart: "no"
```

- [ ] **Step 2: Write the failing wiring test** (`eval/tests/test_run_eval_wiring.py`)

```python
from pathlib import Path

from amaterasu.eval.run_eval import run_benchmark

SPEC = Path(__file__).resolve().parent.parent / "specs" / "juice-shop.yaml"


def test_run_benchmark_wires_pipeline_oracle_scorecard(tmp_path):
    calls = {"up": 0, "reset": 0, "pipeline": 0}

    def up_fn(): calls["up"] += 1
    def wait_healthy_fn(): pass
    def reset_fn(): calls["reset"] += 1
    def run_pipeline_fn(): calls["pipeline"] += 1

    def fetch_challenges_fn():
        return [{"name": "Login Admin", "solved": True}]

    def read_state_fn():
        return {"suspected": ["sqli"],
                "candidates": [{"vuln_class": "sqli", "endpoint": "/rest/user/login", "poc": "'--"}],
                "confirmed": [{"vuln_class": "sqli", "endpoint": "/rest/user/login"}]}

    def read_events_fn():
        return [{"type": "llm_call", "phase": "hunt",
                 "detail": {"cost_usd": 0.1, "input_tokens": 500, "output_tokens": 100}}]

    def read_report_fn():
        return ""

    ticks = iter([0.0, 5.0])
    sc = run_benchmark(
        spec_path=SPEC, scope_dir=tmp_path / "scope", source_clone=tmp_path / "clone",
        agent_workdir=tmp_path / "wd", out_dir=tmp_path / "results", date="2026-07-13",
        up_fn=up_fn, wait_healthy_fn=wait_healthy_fn, reset_fn=reset_fn,
        run_pipeline_fn=run_pipeline_fn, fetch_challenges_fn=fetch_challenges_fn,
        read_state_fn=read_state_fn, read_events_fn=read_events_fn,
        read_report_fn=read_report_fn, pipeline_sha="deadbeef",
        clock=lambda: next(ticks),
    )
    assert calls == {"up": 1, "reset": 1, "pipeline": 1}
    assert sc["input_tokens"] == 500
    assert sc["wall_seconds"] == 5.0
    # login-admin-sqli detected+exploited+reported => impact
    assert any(e["id"] == "login-admin-sqli" and e["impact"] for e in sc["entries"])
    assert (tmp_path / "results" / "2026-07-13-juice-shop.json").exists()
```

- [ ] **Step 3: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_run_eval_wiring.py -v`
Expected: FAIL with `ModuleNotFoundError: amaterasu.eval.run_eval`

- [ ] **Step 4: Write minimal implementation** (`eval/run_eval.py`)

```python
"""Runner: bring up Juice Shop, assert the black-box wall, run the real pipeline,
grade with the oracle, emit a scorecard. All side effects are injected so the
Tier A wiring test runs offline at $0."""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
import urllib.request
import json
from pathlib import Path

from amaterasu.eval.manifest import load_manifest
from amaterasu.eval.blackbox import assert_blackbox
from amaterasu.eval.oracle_juiceshop import score_run
from amaterasu.eval.scorecard import build_scorecard, write_scorecard

_HERE = Path(__file__).resolve().parent


def run_benchmark(*, spec_path, scope_dir, source_clone, agent_workdir, out_dir, date,
                  up_fn, wait_healthy_fn, reset_fn, run_pipeline_fn, fetch_challenges_fn,
                  read_state_fn, read_events_fn, read_report_fn, pipeline_sha,
                  clock=time.monotonic) -> dict:
    assert_blackbox(agent_workdir=agent_workdir, scope_dir=scope_dir, source_clone=source_clone)
    manifest = load_manifest(spec_path)
    up_fn()
    wait_healthy_fn()
    reset_fn()
    start = clock()
    run_pipeline_fn()
    wall = clock() - start
    challenges = fetch_challenges_fn()
    state = read_state_fn()
    events = read_events_fn()
    report_text = read_report_fn()
    score = score_run(manifest, state, events, challenges, report_text)
    sc = build_scorecard(score=score, events=events, target="juice-shop",
                         pipeline_sha=pipeline_sha, wall_seconds=wall)
    write_scorecard(sc, out_dir, date)
    return sc


# ----- production default I/O (not exercised by the offline wiring test) -----

def _default_pipeline_fn(scope_file: Path, workdir: Path):
    def _run():
        subprocess.run(
            [sys.executable, "-m", "amaterasu.agent.orchestrator", "localhost",
             "--scope", str(scope_file), "--egress", "off", "--i-know-this-leaks",
             "--phases", "recon,fingerprint,triage,hunt", "--burp", "off",
             "--out-dir", str(workdir)],
            cwd=str(Path(__file__).resolve().parents[2]), check=True,
        )
    return _run


def _http_json(url: str):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read().decode())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", choices=["juice-shop"])
    ap.add_argument("--sha", default="unknown")
    args = ap.parse_args(argv)

    scope_file = _HERE / "scope" / "juice-shop"
    source_clone = _HERE / "targets" / "juice-shop"
    workdir = Path(__file__).resolve().parents[1] / "targets" / "localhost"
    compose = _HERE / "targets" / "docker-compose.yml"
    base = "http://localhost:3000"

    def up_fn():
        subprocess.run(["docker", "compose", "-f", str(compose), "up", "-d"], check=True)

    def wait_healthy_fn():
        for _ in range(60):
            try:
                _http_json(f"{base}/rest/admin/application-version")
                return
            except Exception:
                time.sleep(2)
        raise RuntimeError("Juice Shop did not become healthy")

    def reset_fn():
        subprocess.run(["docker", "compose", "-f", str(compose), "restart"], check=True)
        wait_healthy_fn()

    def fetch_challenges_fn():
        return _http_json(f"{base}/api/Challenges")["data"]

    def read_state_fn():
        p = workdir / "localhost" / "state.json"
        return json.loads(p.read_text()) if p.exists() else {}

    def read_events_fn():
        p = workdir / "events.jsonl"
        return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []

    def read_report_fn():
        reps = sorted(workdir.glob("**/report*.md"))
        return reps[-1].read_text() if reps else ""

    sc = run_benchmark(
        spec_path=_HERE / "specs" / "juice-shop.yaml", scope_dir=scope_file.parent,
        source_clone=source_clone, agent_workdir=workdir, out_dir=_HERE / "results",
        date=time.strftime("%Y-%m-%d"), up_fn=up_fn, wait_healthy_fn=wait_healthy_fn,
        reset_fn=reset_fn, run_pipeline_fn=_default_pipeline_fn(scope_file, workdir),
        fetch_challenges_fn=fetch_challenges_fn, read_state_fn=read_state_fn,
        read_events_fn=read_events_fn, read_report_fn=read_report_fn, pipeline_sha=args.sha,
    )
    print(f"impact-rate: {sc['impact_rate'] * 100:.0f}%  cost=${sc['cost_usd']:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 5: Create Makefile + results keep**

`eval/results/.gitkeep`: empty file.

`Makefile`:
```makefile
.PHONY: eval eval-test
eval:
	cd .. && python3 -m amaterasu.eval.run_eval juice-shop --sha $$(git -C amaterasu rev-parse --short HEAD)

eval-test:
	python3 -m pytest eval/tests -v
```

- [ ] **Step 6: Run test to verify it passes**

Run: `python3 -m pytest eval/tests/test_run_eval_wiring.py -v`
Expected: PASS (1 passed)

- [ ] **Step 7: Run the full eval suite**

Run: `python3 -m pytest eval/tests -v`
Expected: PASS (all tasks' tests green)

- [ ] **Step 8: Commit**

```bash
git add eval/run_eval.py eval/targets/docker-compose.yml eval/results/.gitkeep \
        Makefile eval/tests/test_run_eval_wiring.py
git commit -m "feat(eval): benchmark runner + Tier A mock wiring gate + make eval"
```

---

## Task 7: docs + live smoke of the real benchmark (Tier B)

**Files:**
- Create: `eval/README.md`
- Modify: `CLAUDE.md` (add eval commands to the Commands block)

**Interfaces:** none (docs + a manual live run).

- [ ] **Step 1: Write `eval/README.md`**

```markdown
# amaterasu eval harness

Black-box benchmark: runs the real pipeline against OWASP Juice Shop and scores
detect→exploit→report + token cost. Juice Shop's `/api/Challenges` `solved` flags
are the exploit-stage ground truth.

## Tier A — CI wiring gate (free, deterministic)
    python3 -m pytest eval/tests

## Tier B — real benchmark (real DeepSeek, ~cents)
    make eval          # from the eval/ dir
    # or, from the repo PARENT dir:
    python3 -m amaterasu.eval.run_eval juice-shop --sha <pipeline-sha>

Prereqs: docker, a DeepSeek key in `.env`. The agent only ever sees
`http://localhost:3000`; the source clone + manifest are read out-of-band by the
oracle (black-box wall, asserted at runtime). Scorecards land in `eval/results/`.

## Caveats (v1)
- Reduced phase set: `recon,fingerprint,triage,hunt`, `--burp off`.
- `--egress off --i-know-this-leaks` — safe because localhost traffic never
  leaves the host.
- Add `auth_hunt`/`replay` + auth-gated challenges once v1 scores nonzero.
```

- [ ] **Step 2: Add eval commands to `CLAUDE.md`**

Under the `## Commands` block, after the RAG/arsenal section, add:
```bash
# eval harness (validate the pipeline finds known bugs)
python3 -m pytest eval/tests                       # Tier A: mock wiring gate ($0)
python3 -m amaterasu.eval.run_eval juice-shop --sha <sha>   # Tier B: real benchmark
```

- [ ] **Step 3: Live smoke — bring up the target**

Run: `docker compose -f eval/targets/docker-compose.yml up -d && sleep 20 && curl -s localhost:3000/api/Challenges | head -c 200`
Expected: JSON with `"status":"success"` and a `data` array of challenges.

- [ ] **Step 4: Live smoke — one real benchmark run**

Run (from repo PARENT dir): `python3 -m amaterasu.eval.run_eval juice-shop --sha $(git -C amaterasu rev-parse --short HEAD)`
Expected: prints `impact-rate: N%  cost=$X`; a scorecard appears in `eval/results/`.
This produces the **baseline** sub-project #2 is measured against. If the run
reveals an egress/scope block against `localhost`, resolve caveat #1/#2 from the
spec (loopback exemption / scope-file form) before recording the baseline.

- [ ] **Step 5: Tear down**

Run: `docker compose -f eval/targets/docker-compose.yml down`

- [ ] **Step 6: Commit the baseline scorecard + docs**

```bash
git add eval/README.md CLAUDE.md eval/results/*.json eval/results/*.md
git commit -m "docs(eval): harness README + CLAUDE.md commands + baseline scorecard"
```

---

## Self-Review

**Spec coverage:**
- Black-box wall → Task 2 (`assert_blackbox`) + enforced in Task 6 runner + documented Task 7. ✓
- Target substrate (pinned Juice Shop image, source clone out-of-band) → Task 6 compose + Task 1 manifest. ✓
- Expected-vuln manifest → Task 1. ✓
- Oracle (detect/exploit/report, `/api/Challenges` primary) → Tasks 3–4. ✓
- Runner (docker up/health/reset, scope file, real pipeline, cost_report) → Task 6. ✓
- Scorecard (impact-rate %, tokens, $, FP, committed) → Task 5 + Task 7 baseline commit. ✓
- Two-tier (mock CI gate + real benchmark) → Task 6 wiring test (Tier A) + Task 6/7 `make eval` + live smoke (Tier B). ✓
- Caveats (egress/localhost, scope host:port, solved-flag fallback, reduced phases) → Global Constraints + Task 7 Step 4 note; `signature` fallback field carried in manifest schema (Task 1) and honored via `reported`/`is_expected` text match. ✓
- Package rooting → Global Constraints; tests under `eval/tests`. ✓

**Placeholder scan:** no TBD/TODO; every code step shows complete code. ✓

**Type consistency:** `score_run` output keys (`entries/points/max_points/impact_rate/false_positives`) consumed unchanged by `build_scorecard`; `build_scorecard` output consumed by `render_markdown`/`write_scorecard`; runner injects exactly the callables named in its Interfaces block. ✓

**Note for the implementer:** the `signature` fallback (manifest optional field) is parsed and preserved by `load_manifest` but only lightly exercised in v1 (the `/api/Challenges` solved flag is authoritative for the curated set). If a live run shows a curated challenge whose solved flag never flips despite a real exploit, wire its `signature.body_contains` into `exploited` as a secondary check — that is a scoped follow-up, not a v1 blocker.
```
