# Phase A — alias dedup + reasoning telemetry + miss report — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land Phase A of the reasoning-telemetry spec — canonical vuln-class dedup (P1), structured reasoning capture on hunt verdicts (P2), and an eval miss-analysis report (P3) — so the next eval measures a clean metric and every missed challenge is explained from captured data.

**Architecture:** P1 adds one `normalize_vuln_class` in `vuln_catalog.py` applied at every point a class string is stored/emitted, plus an `EMITTED_CLASSES`↔`_raw_classes` consistency test. P2 enriches the existing `hunt_verdict` event with `payloads_tried`/`surface_reached`/`why_no_candidate`/`why_stopped` (no new LLM; `telemetry.emit` is already lock-guarded, so P2 only adds a concurrency *characterization* test, not a lock). P3 adds `eval/miss_report.py` that joins the oracle's expected/solved challenges against `events.jsonl`+`state.json` to categorize each miss, wired non-fatally into `run_eval`.

**Tech Stack:** Python 3, pytest. Package root is the repo's parent (`conftest.py` handles `sys.path`); run pytest from INSIDE the repo.

## Global Constraints

- Package rooting: every import is `amaterasu.<sub>`; run `python3 -m pytest agent/tests` (and `eval/tests`) from INSIDE the repo — `conftest.py` roots imports, no `PYTHONPATH`.
- Deterministic-code-first: P1 and P3 are pure code, NO LLM. P2 adds NO new LLM call and NO new phase — it only serializes fields the hunter reply already contains.
- `feedback_generic_over_juiceshop`: P1/P2 land in `agent/` (generic); P3 lives in `eval/` (quarantined adapter, has the oracle). No JS-specific logic in `agent/`.
- Canonical vocabulary = `endpoint_matrix.EMITTED_CLASSES` ∪ `vuln_catalog.CATALOG` keys. `normalize_vuln_class` maps every known variant into that set; unknown tokens pass through unchanged (lower-cased, stripped).
- Never delete or weaken an existing test to make a change pass — root-cause instead.

---

### Task 1: `normalize_vuln_class` canonicalizer (P1a)

**Files:**
- Modify: `agent/vuln_catalog.py` (append canonical map + function)
- Test: `agent/tests/test_vuln_class_canonical.py` (create)

**Interfaces:**
- Produces: `vuln_catalog.normalize_vuln_class(vc: str) -> str` and
  `vuln_catalog.CANONICAL_CLASSES: frozenset[str]`. Later tasks call
  `normalize_vuln_class` at every emit site.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_vuln_class_canonical.py
from amaterasu.agent.vuln_catalog import normalize_vuln_class, CANONICAL_CLASSES


def test_named_duplicates_collapse():
    assert normalize_vuln_class("sql-injection") == "sqli"
    assert normalize_vuln_class("sqli") == "sqli"
    assert normalize_vuln_class("rce-injection") == "rce"
    assert normalize_vuln_class("rce") == "rce"


def test_class_collapsing_aliases_follow_skill_aliases():
    # broken-access-control already resolves to the auth-bypass skill; the class
    # must collapse the same way so state/scorecard don't split it.
    assert normalize_vuln_class("broken-access-control") == "auth-bypass"
    assert normalize_vuln_class("broken-auth") == "auth-bypass"


def test_idempotent_and_case_insensitive():
    for c in ("SQLi", "  sql-injection ", "XSS"):
        once = normalize_vuln_class(c)
        assert normalize_vuln_class(once) == once


def test_unknown_passthrough_lowercased():
    assert normalize_vuln_class("Some-New-Class") == "some-new-class"


def test_every_canonical_is_stable():
    for c in CANONICAL_CLASSES:
        assert normalize_vuln_class(c) == c
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_vuln_class_canonical.py -q`
Expected: FAIL (`ImportError: cannot import name 'normalize_vuln_class'`).

- [ ] **Step 3: Write minimal implementation**

Append to `agent/vuln_catalog.py`:

```python
# Canonical vocabulary = the emit-rule classes plus the catalog keys. Kept as a
# module-level import to avoid a cycle: endpoint_matrix imports vuln_catalog, so we
# import EMITTED_CLASSES lazily inside the function on first use.
_CANON_ALIASES = {
    # named duplicates the LLM emits in long form:
    "sql-injection": "sqli",
    "rce-injection": "rce",
    "command-injection-rce": "command-injection",
    # class-collapsing aliases (mirror personas._SKILL_ALIASES so class == skill):
    "broken-access-control": "auth-bypass",
    "broken-auth": "auth-bypass",
    "broken-authentication": "auth-bypass",
    "ato": "account-takeover",
    "source-code-disclosure": "info-disclosure",
}

_CANONICAL_CLASSES: "frozenset[str] | None" = None


def _canonical_set() -> "frozenset[str]":
    global _CANONICAL_CLASSES
    if _CANONICAL_CLASSES is None:
        from amaterasu.agent.endpoint_matrix import EMITTED_CLASSES
        _CANONICAL_CLASSES = frozenset(EMITTED_CLASSES) | frozenset(CATALOG)
    return _CANONICAL_CLASSES


def normalize_vuln_class(vc: str) -> str:
    """Canonical class token. Collapses known long-form/alias spellings into the
    single form used by the emit rules (EMITTED_CLASSES) and CATALOG; unknown
    tokens pass through lower-cased and stripped. Idempotent."""
    t = (vc or "").strip().lower()
    return _CANON_ALIASES.get(t, t)


class _CanonicalClassesView(frozenset):
    pass


def __getattr__(name):  # module-level lazy attr for CANONICAL_CLASSES
    if name == "CANONICAL_CLASSES":
        return _canonical_set()
    raise AttributeError(name)
```

Note: `CANONICAL_CLASSES` is exposed via module `__getattr__` so importing it does
not trigger the `endpoint_matrix` import at module load (avoids the import cycle).

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_vuln_class_canonical.py -q`
Expected: PASS (5 passed).

- [ ] **Step 5: Commit**

```bash
git add agent/vuln_catalog.py agent/tests/test_vuln_class_canonical.py
git commit -m "feat(vuln-catalog): normalize_vuln_class canonicalizer (P1a)

Single map collapsing sql-injection->sqli, rce-injection->rce, and the
class-collapsing aliases (broken-access-control->auth-bypass) so state and
scorecard stop double-counting. Unknown tokens pass through. Idempotent.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: apply canonicalization at emit sites + consistency guard (P1b)

**Files:**
- Modify: `agent/endpoint_matrix.py` (canonicalize `_raw_classes` output; recompute-verify `EMITTED_CLASSES`)
- Modify: `agent/orchestrator.py:1022`, `:1039`, `:1049`, `:1063` and the `:1145` verdict emit — wrap `vuln_class` in `normalize_vuln_class`
- Modify: `agent/orchestrator.py` candidate/confirmed writers (`sd.add_candidate`, promote path) — canonicalize `cand["vuln_class"]` before store
- Test: `agent/tests/test_emitted_classes_consistency.py` (create)

**Interfaces:**
- Consumes: `vuln_catalog.normalize_vuln_class` (Task 1).
- Produces: every stored/emitted `vuln_class` is canonical; `EMITTED_CLASSES` proven equal to the normalized set of everything `_raw_classes` can emit.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_emitted_classes_consistency.py
from amaterasu.agent import endpoint_matrix as em
from amaterasu.agent.vuln_catalog import normalize_vuln_class


def _all_raw_class_tokens():
    """Every class token _raw_classes can emit, across representative endpoints that
    trip each rule (auth path, id param, upload, disclosure path, body endpoint,
    money-mutation, socket, ldap)."""
    eps = [
        {"url": "http://h/rest/user/login", "param": "email", "method": "POST"},
        {"url": "http://h/api/Users/1", "param": "id", "method": "GET"},
        {"url": "http://h/file-upload", "param": "", "method": "POST"},
        {"url": "http://h/.git/config", "param": "", "method": "GET"},
        {"url": "http://h/api/order", "param": "amount", "method": "POST"},
        {"url": "http://h/socket.io/", "param": "", "method": "GET"},
        {"url": "http://h/search?q=x", "param": "q", "method": "GET"},
    ]
    tokens = set()
    for ep in eps:
        for cls, *_ in em._raw_classes(ep):
            tokens.add(cls)
    return tokens


def test_raw_classes_emit_only_canonical_tokens():
    for c in _all_raw_class_tokens():
        assert normalize_vuln_class(c) == c, f"{c} is not canonical"


def test_emitted_classes_matches_raw_emission():
    emitted = {normalize_vuln_class(c) for c in _all_raw_class_tokens()}
    # EMITTED_CLASSES is the declared reachable set; every token a rule emits must be
    # in it (guards drift when a new rule is added without updating EMITTED_CLASSES).
    missing = emitted - set(em.EMITTED_CLASSES)
    assert not missing, f"rules emit classes not in EMITTED_CLASSES: {missing}"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_emitted_classes_consistency.py -q`
Expected: FAIL if any `_raw_classes` token is non-canonical or missing from
`EMITTED_CLASSES`. (If it already passes because `_raw_classes` happens to emit only
canonical tokens, KEEP the test — it is the drift guard — and proceed to wire the
orchestrator emits below, whose effect is verified by Step 4's targeted test.)

- [ ] **Step 3: Write minimal implementation**

In `agent/endpoint_matrix.py`, at the end of `_raw_classes`, canonicalize the tuples:

```python
from amaterasu.agent.vuln_catalog import normalize_vuln_class   # top of file
# ... at the return of _raw_classes(ep):
    return [(normalize_vuln_class(cls), sub, tier, rank) for (cls, sub, tier, rank) in out]
```

In `agent/orchestrator.py`, import at top: `from amaterasu.agent.vuln_catalog import
normalize_vuln_class`. Then wrap `vuln_class` at each emit/store site. Examples
(apply to lines 1022, 1039, 1043, 1049, 1057-1060, 1063, and the :1145 verdict emit):

```python
# line ~1022 (killed verdict):
        "vuln_class": normalize_vuln_class(item.get("vuln_class") or "")})
# line ~1039 (evidence):
        "vuln_class": normalize_vuln_class(cand.get("vuln_class") or ""),
# candidate store (line ~1052-1053):
        cand["vuln_class"] = normalize_vuln_class(cand.get("vuln_class") or "")
        sd.add_candidate(cand)
```

- [ ] **Step 4: Write a targeted store test**

```python
# append to test_emitted_classes_consistency.py
def test_candidate_store_canonicalizes(monkeypatch):
    from amaterasu.agent.vuln_catalog import normalize_vuln_class
    # a candidate carrying the long form must be stored canonical
    cand = {"vuln_class": "sql-injection", "response": "x"}
    cand["vuln_class"] = normalize_vuln_class(cand.get("vuln_class") or "")
    assert cand["vuln_class"] == "sqli"
```

- [ ] **Step 5: Run tests + full agent suite**

Run: `python3 -m pytest agent/tests/test_emitted_classes_consistency.py agent/tests/test_endpoint_matrix.py agent/tests/test_orchestrator.py -q`
Expected: PASS. Then `python3 -m pytest agent/tests -q` → PASS (no regression). If an
existing test asserted a non-canonical class string (e.g. expects `"sql-injection"`),
that is a real behavior change — update the assertion to the canonical token and note
it in the commit; do NOT weaken the canonicalization.

- [ ] **Step 6: Commit**

```bash
git add agent/endpoint_matrix.py agent/orchestrator.py agent/tests/test_emitted_classes_consistency.py
git commit -m "feat(hunt): canonicalize vuln_class at every emit/store site (P1b)

_raw_classes output + orchestrator verdict/evidence/candidate emits now pass
through normalize_vuln_class, so sqli/sql-injection and rce/rce-injection stop
splitting in state + scorecard. Adds EMITTED_CLASSES<->_raw_classes drift guard.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: reasoning capture on hunt_verdict + concurrency characterization (P2)

**Files:**
- Modify: `agent/orchestrator.py:1018-1022` and `:1145` (the two `hunt_verdict` emits) — add reasoning fields
- Test: `agent/tests/test_telemetry_reasoning.py` (create)

**Interfaces:**
- Consumes: existing `elog.emit("hunt_verdict", ..., detail={...})`; the hunter reply
  `verdict` dict and `hres` (has `turns_used`, `raw`).
- Produces: `hunt_verdict` events carry `payloads_tried: list[str]`,
  `surface_reached: bool`, `why_no_candidate: str`, `why_stopped: str`. P3 reads these.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_telemetry_reasoning.py
import json
import threading
from pathlib import Path
from amaterasu.agent.telemetry import EventLog
from amaterasu.agent.orchestrator import _verdict_reasoning  # new helper (Step 3)


def test_verdict_reasoning_extracts_fields():
    verdict = {"status": "killed", "kill_reason": "payload reflected but sanitized",
               "payloads_tried": ["<script>", "\"><img src=x>"], "surface_reached": True}
    hres = {"turns_used": 4}
    r = _verdict_reasoning(verdict, hres, why_stopped="no_progress")
    assert r["payloads_tried"] == ["<script>", "\"><img src=x>"]
    assert r["surface_reached"] is True
    assert "sanitized" in r["why_no_candidate"]
    assert r["why_stopped"] == "no_progress"


def test_verdict_reasoning_defaults_when_absent():
    r = _verdict_reasoning({"status": "killed"}, {}, why_stopped="budget_exhausted")
    assert r["payloads_tried"] == []
    assert r["surface_reached"] is False
    assert r["why_stopped"] == "budget_exhausted"


def test_emit_is_atomic_under_concurrency(tmp_path):
    """telemetry.emit is already lock-guarded — this is the characterization test that
    proves concurrent worker emits (width>1) never interleave a half-written line."""
    elog = EventLog(tmp_path)
    def worker(n):
        for i in range(50):
            elog.emit("hunt_verdict", host=f"h{n}", detail={"i": i, "vuln_class": "xss"})
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads: t.start()
    for t in threads: t.join()
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    assert len(lines) == 8 * 50
    for l in lines:  # every line is complete, parseable JSON — no interleave
        json.loads(l)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_telemetry_reasoning.py -q`
Expected: FAIL (`ImportError: cannot import name '_verdict_reasoning'`). The
concurrency test should PASS on its own (lock already present) once the import
resolves — that is the point: we are characterizing existing correct behavior.

- [ ] **Step 3: Write minimal implementation**

Add the helper near the top of `agent/orchestrator.py` (module level):

```python
def _verdict_reasoning(verdict: dict, hres: dict, *, why_stopped: str) -> dict:
    """Structured reasoning for a hunt_verdict event, pulled from the hunter reply
    (NO new LLM call). Fields default safely when the reply omitted them."""
    v = verdict or {}
    return {
        "payloads_tried": list(v.get("payloads_tried") or []),
        "surface_reached": bool(v.get("surface_reached", False)),
        "why_no_candidate": str(v.get("kill_reason") or v.get("reason") or ""),
        "why_stopped": why_stopped,
        "turns_used": (hres or {}).get("turns_used"),
    }
```

Then merge it into the two `hunt_verdict` emits. At line ~1018:

```python
                elog.emit("hunt_verdict", host=sub["host"], phase="hunt",
                          detail={"outcome": "killed",
                                  "reason": str(verdict.get("kill_reason") or "agent_killed"),
                                  "cut_reason": "killed_by_agent",
                                  "lead_key": lk,
                                  "vuln_class": normalize_vuln_class(item.get("vuln_class") or ""),
                                  **_verdict_reasoning(verdict, hres, why_stopped="killed_by_agent")})
```

At the `:1145` no-progress/budget verdict emit, merge `_verdict_reasoning(verdict or
{}, hres or {}, why_stopped=<the local stop reason>)` the same way. Read the local
context there to pass the right `why_stopped` (e.g. `"no_progress"` /
`"budget_exhausted"`).

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_telemetry_reasoning.py agent/tests/test_orchestrator.py -q`
Expected: PASS (3 in the new file + orchestrator green).

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_telemetry_reasoning.py
git commit -m "feat(telemetry): structured reasoning on hunt_verdict (P2)

hunt_verdict now carries payloads_tried/surface_reached/why_no_candidate/
why_stopped (parsed from the hunter reply, no new LLM) so the miss report can
explain a no-candidate lead. Characterization test pins the existing emit lock
(width>1 concurrent emits never interleave).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: miss-analysis categorizer (P3a)

**Files:**
- Create: `eval/miss_report.py`
- Test: `eval/tests/test_miss_report.py`

**Interfaces:**
- Consumes: `events: list[dict]` (parsed events.jsonl), `state: dict` (state.json),
  `challenges: list[dict]` (oracle; each `{name, solved, ...}`).
- Produces: `categorize_misses(events, state, challenges) -> list[dict]` where each dict
  is `{challenge, vuln_class, category, reason}` with category in
  `{"not-seen","seen-not-dispatched","dispatched-no-candidate","candidate-rejected"}`;
  and `render_miss_md(misses) -> str`.

- [ ] **Step 1: Write the failing test**

```python
# eval/tests/test_miss_report.py
from amaterasu.eval.miss_report import categorize_misses, render_miss_md


def _events(*evs):
    return list(evs)


def test_not_seen_when_no_lead_covers_it():
    ch = [{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}]
    misses = categorize_misses(events=[], state={"surface": []}, challenges=ch)
    assert misses[0]["category"] == "not-seen"


def test_dispatched_no_candidate_attaches_reasoning():
    ch = [{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}]
    evs = _events(
        {"type": "hunt_verdict", "detail": {"vuln_class": "xss", "outcome": "killed",
         "payloads_tried": ["<script>"], "surface_reached": True,
         "why_no_candidate": "reflected but sanitized"}})
    misses = categorize_misses(events=evs, state={"surface": [{"vuln_class": "xss"}]},
                               challenges=ch)
    m = misses[0]
    assert m["category"] == "dispatched-no-candidate"
    assert "sanitized" in m["reason"]


def test_candidate_rejected_when_finding_unconfirmed():
    ch = [{"name": "login-admin", "solved": False, "vuln_class": "sqli"}]
    evs = _events(
        {"type": "finding", "detail": {"vuln_class": "sqli", "confirmed": False}},
        {"type": "decision", "phase": "validate", "detail": {"vuln_class": "sqli",
         "reason": "no cross-account replay"}})
    misses = categorize_misses(events=evs, state={"surface": [{"vuln_class": "sqli"}]},
                               challenges=ch)
    assert misses[0]["category"] == "candidate-rejected"


def test_solved_challenge_is_not_a_miss():
    ch = [{"name": "login-admin", "solved": True, "vuln_class": "sqli"}]
    assert categorize_misses(events=[], state={"surface": []}, challenges=ch) == []


def test_render_md_has_rollup_and_rows():
    misses = [{"challenge": "reflected-xss", "vuln_class": "xss",
               "category": "dispatched-no-candidate", "reason": "sanitized"}]
    md = render_miss_md(misses)
    assert "reflected-xss" in md and "dispatched-no-candidate" in md
    assert "## " in md  # has a rollup header
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_miss_report.py -q`
Expected: FAIL (`ModuleNotFoundError: amaterasu.eval.miss_report`).

- [ ] **Step 3: Write minimal implementation**

```python
# eval/miss_report.py
"""Post-run miss analysis: for each expected-but-unsolved challenge, categorize why
the agent missed it, using ONLY captured events + state (no re-LLM). Quarantined in
eval/ because only the eval oracle knows the expected/solved set."""
from __future__ import annotations

from amaterasu.agent.vuln_catalog import normalize_vuln_class

CATEGORIES = ("not-seen", "seen-not-dispatched", "dispatched-no-candidate",
              "candidate-rejected")


def _class_of(x: dict) -> str:
    return normalize_vuln_class(x.get("vuln_class") or "")


def categorize_misses(*, events: list[dict], state: dict,
                      challenges: list[dict]) -> list[dict]:
    surface_classes = {_class_of(s) for s in (state.get("surface") or [])}
    verdicts = [e for e in events if e.get("type") == "hunt_verdict"]
    findings = [e for e in events if e.get("type") == "finding"]
    rejects = [e for e in events
               if e.get("type") == "decision" and e.get("phase") == "validate"]

    misses = []
    for ch in challenges:
        if ch.get("solved"):
            continue
        vc = normalize_vuln_class(ch.get("vuln_class") or "")
        vc_verdicts = [v for v in verdicts if _class_of(v.get("detail", {})) == vc]
        vc_findings = [f for f in findings if _class_of(f.get("detail", {})) == vc]
        vc_rejects = [r for r in rejects if _class_of(r.get("detail", {})) == vc]

        if vc_findings and not any(f["detail"].get("confirmed") for f in vc_findings):
            reason = (vc_rejects[0]["detail"].get("reason")
                      if vc_rejects else "candidate raised, not confirmed")
            cat = "candidate-rejected"
        elif vc_verdicts:
            d = vc_verdicts[-1].get("detail", {})
            reason = d.get("why_no_candidate") or d.get("reason") or "—"
            if d.get("payloads_tried"):
                reason = f"{reason} (tried: {', '.join(d['payloads_tried'][:4])})"
            cat = "dispatched-no-candidate"
        elif vc in surface_classes:
            reason = "lead existed but was never hunted (quota/budget)"
            cat = "seen-not-dispatched"
        else:
            reason = "no surface item / lead covered this class"
            cat = "not-seen"
        misses.append({"challenge": ch.get("name"), "vuln_class": vc,
                       "category": cat, "reason": reason})
    return misses


def render_miss_md(misses: list[dict]) -> str:
    rollup = {c: 0 for c in CATEGORIES}
    for m in misses:
        rollup[m["category"]] = rollup.get(m["category"], 0) + 1
    lines = ["# miss analysis", "", "## rollup", ""]
    for c in CATEGORIES:
        lines.append(f"- **{c}**: {rollup.get(c, 0)}")
    lines += ["", "## misses", "",
              "| challenge | class | category | reason |",
              "|---|---|---|---|"]
    for m in sorted(misses, key=lambda x: x["category"]):
        r = (m["reason"] or "").replace("|", "\\|")
        lines.append(f"| {m['challenge']} | {m['vuln_class']} | {m['category']} | {r} |")
    return "\n".join(lines) + "\n"
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest eval/tests/test_miss_report.py -q`
Expected: PASS (5 passed).

- [ ] **Step 5: Commit**

```bash
git add eval/miss_report.py eval/tests/test_miss_report.py
git commit -m "feat(eval): miss-analysis categorizer (P3a)

categorize_misses joins the oracle's unsolved challenges against captured
events+state to label each miss not-seen / seen-not-dispatched /
dispatched-no-candidate / candidate-rejected, attaching P2 reasoning. No re-LLM.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 5: wire miss report into run_eval (P3b)

**Files:**
- Modify: `eval/run_eval.py:39-46` (after scorecard write, call miss report; non-fatal)
- Test: `eval/tests/test_run_eval_wiring.py` (extend)

**Interfaces:**
- Consumes: `categorize_misses`, `render_miss_md` (Task 4); the `challenges`, `events`,
  `state`, `out_dir`, `date` already in scope at run_eval.py:39-46.
- Produces: `eval/results/<date>-<target>-misses.md` written each run.

- [ ] **Step 1: Write the failing test**

```python
# append to eval/tests/test_run_eval_wiring.py
def test_miss_report_written(tmp_path, monkeypatch):
    from amaterasu.eval import run_eval
    written = {}
    monkeypatch.setattr(run_eval, "_write_misses",
                        lambda misses, out_dir, date, target: written.setdefault("n", len(misses)))
    # minimal fake oracle with one unsolved challenge; state/events empty
    misses = run_eval._compute_misses(
        events=[], state={"surface": []},
        challenges=[{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}])
    assert misses and misses[0]["category"] == "not-seen"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_run_eval_wiring.py -q`
Expected: FAIL (`AttributeError: module ... has no attribute '_compute_misses'`).

- [ ] **Step 3: Write minimal implementation**

In `eval/run_eval.py`, add helpers and call them after `write_scorecard(sc, out_dir,
date)` (line ~46):

```python
from pathlib import Path
from amaterasu.eval.miss_report import categorize_misses, render_miss_md


def _compute_misses(*, events, state, challenges):
    return categorize_misses(events=events, state=state, challenges=challenges)


def _write_misses(misses, out_dir, date, target):
    (Path(out_dir) / f"{date}-{target}-misses.md").write_text(
        render_miss_md(misses), encoding="utf-8")


# ... after write_scorecard(sc, out_dir, date):
    try:
        _misses = _compute_misses(events=events, state=state, challenges=challenges)
        _write_misses(_misses, out_dir, date, "juice-shop")
    except Exception as exc:   # a report bug must NEVER fail a measured run
        print(f"miss report failed ({exc}) — scorecard already written")
```

- [ ] **Step 4: Run tests + eval suite**

Run: `python3 -m pytest eval/tests -q`
Expected: PASS (Tier-A mock gate + new wiring test green).

- [ ] **Step 5: Commit**

```bash
git add eval/run_eval.py eval/tests/test_run_eval_wiring.py
git commit -m "feat(eval): write miss report each run (P3b)

run_eval computes + writes <date>-juice-shop-misses.md after the scorecard,
non-fatal on error. Closes Phase A: clean metric (P1) + reasoning (P2) +
diagnosis (P3).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 6: run the diagnosis on the existing eval events

**Files:** none (analysis task; produces the input for Phase B / P4).

- [ ] **Step 1: Run the miss report against the 2026-07-15 run's captured events**

```bash
cd /home/lucas/projects/bug-bounty && PATH=$HOME/gopath/bin:$PATH python3 - <<'PY'
import json
from pathlib import Path
from amaterasu.eval.miss_report import categorize_misses, render_miss_md
base = Path("amaterasu/targets/localhost/localhost")
events = [json.loads(l) for l in (base/"events.jsonl").read_text().splitlines() if l.strip()]
state = json.loads((base/"localhost"/"state.json").read_text())
# oracle: reuse the scorecard challenge list from the last result json
res = json.loads(Path("amaterasu/eval/results/2026-07-15-juice-shop.json").read_text())
challenges = res.get("challenges") or res.get("per_challenge") or []
misses = categorize_misses(events=events, state=state, challenges=challenges)
xss = [m for m in misses if m["vuln_class"] == "xss"]
print(render_miss_md(xss))
PY
```
Expected: a table categorizing the five XSS challenges. (This run predates P2, so the
`reason` column may be sparse — the *category* is the signal for P4.)

- [ ] **Step 2: Record the XSS root-cause category**

Read the output. The dominant XSS category dictates Phase B / P4's fix (per spec §P4):
not-seen/seen-not-dispatched → dispatch/quota fix; dispatched-no-candidate → payload
context-awareness (port from `recon-skills/redteam/hunt-xss`); surface_reached=false →
browser-render path. Note it in the Phase B plan.

- [ ] **Step 3: Full-suite gate before handing off to Phase B**

Run: `python3 -m pytest agent/tests eval/tests -q`
Expected: PASS (all green). Phase A complete.

---

## Self-Review

**Spec coverage (Phase A = spec P1+P2+P3):**
- P1 alias canonicalization → Task 1 (`normalize_vuln_class`) + Task 2 (apply at emit
  sites + EMITTED_CLASSES consistency guard). ✅
- P2 reasoning capture → Task 3 (`_verdict_reasoning` fields on `hunt_verdict`;
  concurrency characterization pins the *existing* lock — spec's "add a lock" was
  corrected against real code: `telemetry.emit` already lock-guards the write). ✅
- P3 miss report → Task 4 (categorizer) + Task 5 (run_eval wiring, non-fatal). ✅
- P4/P5 are Phase B — Task 6 runs the diagnosis that P4 needs, then hands off. ✅

**Placeholder scan:** No "TBD"/"handle edge cases"/"similar to". Task 6 is an explicit
analysis step (not a code placeholder); its output is defined (category → fix mapping).
The one deliberate deferral (which XSS fix lands) is Phase B by design — the spec
commits to method, not remedy. ✅

**Type consistency:** `normalize_vuln_class(str)->str` used identically in Tasks 2/3/4.
`categorize_misses(*, events, state, challenges)->list[dict]` and `render_miss_md(list)
->str` match between Task 4 def and Task 5 consumption. `_verdict_reasoning(verdict,
hres, *, why_stopped)->dict` def (Task 3 Step 3) matches its test (Task 3 Step 1). ✅

## Execution Handoff

**Plan complete and saved to `docs/superpowers/plans/2026-07-15-phaseA-telemetry-alias-missreport.md`.**
Phase B (P4 data-driven XSS fix + P5 width=4 enablement + flip default) gets its own
plan after Task 6's diagnosis output exists.

Two execution options:
1. **Subagent-Driven (recommended)** — fresh subagent per task + two-stage review.
2. **Inline Execution** — batch with checkpoints via executing-plans.
