# Sector Intel (RAG-backed) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the hunt pipeline conditional sector awareness — a deterministic detector maps a target → industry vertical, and triage injects a token-thrifty `rag_search` pointer to a dense sector reference that lives in RAG.

**Architecture:** A new RAG reference skill (`sector-intel-reference`) holds the dense per-vertical intel (distilled from recon-skills `sector-notes.md`). A new deterministic module `agent/sector.py` detects the sector from fingerprint tokens + program-context text. `triage.py` consults the detector and, on a hit, appends one line teaching the agent to `rag_search` the baseline. The orchestrator loads program-context text once and threads it to triage. All additive; the full corpus is never inlined.

**Tech Stack:** Python 3 / pytest, amaterasu RAG (`rag/ingest` auto-ingests `arsenal/skills/**`), `agent/personas.flat_tech`, `agent/triage.py`, `agent/orchestrator.py`. Markdown + YAML frontmatter for the skill.

## Global Constraints

- **Additive only.** New files + additive edits. `triage.run_triage` and `orchestrator.run` gain a keyword-only `context_text: str = ""` (backward-compatible default) — no existing caller/test breaks. No existing behavior removed. (spec §5)
- **Deterministic detection.** `detect_sector` is pure code, no LLM. The LLM's only new input is a one-line retrieval pointer. (spec §5)
- **Token-thrifty.** The full sector corpus is NEVER inlined into a prompt; it is fetched from RAG on demand. The triage prompt grows by at most one line. (spec §1, §5)
- **Not a sweep.** No mass-recon, no target compilation, no new scanning. Per-host conditional enrichment only. (spec §5, §7)
- **No new port scanner.** Detection uses existing fingerprint web-tech tokens + context keywords only. (spec §4.2, §7)
- **No vuln-class biasing.** The detected sector is advisory intel + a pointer; it never injects suspected exploit classes. The advisory carries `vuln_class: "sector-intel"`, which deliberately matches NO hunt skill via `skill_dir_for`. (spec §4.3, §7)
- **amaterasu skill frontmatter schema** (so RAG ingest works): every NEW SKILL.md frontmatter MUST include `name:` (== dir name), `doc_id:` (== name), `capability_id:` (== name), `category:`, `vuln_class:`, `impact_tier:` (integer), `description:`, `sources:` (list), and a `tags: []` line. (verified: `rag/ingest.py`; matches item-2 skills)
- **Source attribution.** The reference skill's `sources:` names `recon-skills (MIT) — offensive-osint/references/sector-notes.md`. (spec §5)
- **Tests run from INSIDE the repo:** `python3 -m pytest agent/tests arsenal/tests` (conftest roots imports; no PYTHONPATH). (CLAUDE.md)
- **Scripts dropped** — not in scope for this item. (spec §2, §7)

---

## File Structure

| File | Responsibility | Action |
|---|---|---|
| `arsenal/skills/sector-intel-reference/SKILL.md` | Dense per-vertical sector intel (6 verticals) for RAG | Create |
| `arsenal/tests/test_sector_intel_skill.py` | Frontmatter + parse + vertical-coverage test for the skill | Create |
| `agent/sector.py` | `SECTOR_TRIGGERS`, `SECTOR_MIN_CONFIDENCE`, `detect_sector(fp, context_text)` | Create |
| `agent/tests/test_sector.py` | Detector unit tests + E2E chain test | Create |
| `agent/triage.py` | `run_triage` gains `context_text`; `_body` appends sector pointer; merged signals carry `sector-intel` advisory | Modify |
| `agent/tests/test_triage.py` | Pointer-injection + advisory-entry + no-match backward-compat tests | Modify |
| `agent/orchestrator.py` | `_read_context(scope)`; `run()` + `main()` thread `context_text` to triage | Modify |
| `agent/tests/test_orchestrator.py` (or new `test_read_context.py`) | `_read_context` unit test | Modify/Create |

Source corpus to distill from (read-only):
`/home/lucas/projects/bug-bounty/recon-skills/redteam/offensive-osint/references/sector-notes.md`

---

## Task 1: Sector reference skill (RAG corpus)

**Files:**
- Create: `arsenal/skills/sector-intel-reference/SKILL.md`
- Test: `arsenal/tests/test_sector_intel_skill.py`

**Interfaces:**
- Consumes: nothing (leaf content).
- Produces: a RAG-ingestable, plugin-symlinkable reference skill named `sector-intel-reference`, retrievable via `rag_search "<sector> sector baseline"`. No Python interface.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_sector_intel_skill.py`:

```python
from amaterasu.rag.ingest import parse_md
from amaterasu.rag.config import ARSENAL_SKILLS

_REQUIRED_FM = ("name", "doc_id", "capability_id", "category",
                "vuln_class", "impact_tier", "description", "sources", "tags")
_VERTICALS = ("healthcare", "finance", "ics", "iot", "government", "maritime")


def test_sector_intel_reference_parses_and_is_complete():
    path = ARSENAL_SKILLS / "sector-intel-reference" / "SKILL.md"
    fm, body = parse_md(path.read_text())
    # frontmatter schema
    for key in _REQUIRED_FM:
        assert key in fm, f"missing frontmatter key: {key}"
    assert fm["name"] == "sector-intel-reference"
    assert fm["doc_id"] == "sector-intel-reference"
    assert fm["capability_id"] == "sector-intel-reference"
    assert int(fm["impact_tier"]) == 3
    assert fm["category"] == "reference"
    assert "recon-skills" in str(fm["sources"]).lower()
    # all 6 verticals named in the body
    low = body.lower()
    for v in _VERTICALS:
        assert v in low, f"vertical not covered: {v}"
    # ICS active-probing caution preserved
    assert "roe" in low or "rules of engagement" in low
    # non-trivial
    assert len(body) > 1800
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_sector_intel_skill.py -v`
Expected: FAIL — file does not exist (`FileNotFoundError` or assertion on missing path).

- [ ] **Step 3: Create the skill**

First read the source to distill (do NOT copy verbatim):
`/home/lucas/projects/bug-bounty/recon-skills/redteam/offensive-osint/references/sector-notes.md`

Create `arsenal/skills/sector-intel-reference/SKILL.md`. Frontmatter exactly:

```markdown
---
name: sector-intel-reference
doc_id: sector-intel-reference
capability_id: sector-intel-reference
category: reference
vuln_class: recon
impact_tier: 3
description: "Per-industry attack-surface baselines — protocols, ports, vendor/product tells, sector google-dorks, and severity-escalation rules for healthcare, finance, ICS/SCADA, IoT/SOHO, government, and maritime/aviation/automotive targets. Consulted on demand when triage detects a sector. Conditional enrichment, not a sweep."
sources:
  - "recon-skills (MIT) — redteam/offensive-osint/references/sector-notes.md"
tags: []
---

# Sector Intel Reference

> Sector intel is **additive** — most recon generalizes; these are the extra,
> vertical-specific surface elements worth flagging. Consult when triage reports a
> detected sector (`rag_search "<sector> sector baseline"`).

## Healthcare
[Distill: DICOM (11112 / 4242 test), HL7 v2 (2575 plaintext), HL7 FHIR (`/fhir/R4/<resource>`, SMART-on-FHIR auth varies); EHR vendors Epic/Cerner-Oracle Health/Allscripts-Veradigm/Athenahealth/NextGen/Meditech/eClinicalWorks (each w/ CVE history); dorks `site:{d} ("EHR" OR "PACS" OR "PHI" OR "HIPAA")`, `intitle:"Epic Systems" "{target}"`; severity: PHI exposure → CRITICAL, HL7/DICOM open without auth → CRITICAL.]

## Finance
[Distill: SWIFT Alliance Web Platform (external-facing → CRITICAL), FIX protocol (9876, cleartext), Bloomberg (VDI), trading vendors Fidessa/Charles River/Eze/Aladdin, banking middleware Temenos T24/Finacle/FIS/Jack Henry/Fiserv (CVE history); dorks `site:{d} ("PCI" OR "SOX" OR "GLBA" OR "MAS")`, `intitle:"Temenos" "{target}"`; severity: account/balance data, SWIFT, or trade-execution surface exposure → CRITICAL.]

## ICS / SCADA / OT
> **Caution:** ICS/SCADA often runs legacy systems where even passive scanning can disrupt. Do NOT actively probe ICS without explicit RoE coverage and OT-team coordination.

[Distill: Modbus 502/TCP, BACnet 47808/UDP, Siemens S7 102 (ISO-TSAP), DNP3 20000/TCP, EtherNet/IP 44818/TCP, Niagara Framework 1911/4911/5011/502, Honeywell EBI/Tridium, GE Proficy/iFIX; common findings: unauth read (BACnet point list, Modbus register read), default HMI creds, public engineering workstations.]

## IoT / Consumer / SOHO
[Distill from sector-notes §47.4: typical device tells, default-cred exposure, firmware/management interfaces.]

## Government
[Distill from sector-notes §47.5: platform tells, compliance-driven severity.]

## Maritime / Aviation / Automotive
[Distill from sector-notes §47.6: AIS/ACARS/fleet-management tells, exposure severity.]

## Universal caveat
[Distill §47.7: sector intel is additive, not a substitute for general recon; confirm each tell before relying on it. Non-regulated SMB sectors are explicitly low-priority and are NOT a mass-recon target list here.]
```

Replace each `[Distill: …]` block with the actual distilled intel from the matching `sector-notes.md` section (real ports, real vendor names, real dorks, real severity rules). Keep the ICS caution. Aim for tight, command/signature-dense content (≈ the source density), not prose padding. Ensure the lowercase body contains the literal substrings `healthcare`, `finance`, `ics`, `iot`, `government`, `maritime`, and `roe`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_sector_intel_skill.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/sector-intel-reference/SKILL.md arsenal/tests/test_sector_intel_skill.py
git commit -m "feat(skills): add sector-intel-reference (distilled from recon-skills sector-notes)"
```

---

## Task 2: Deterministic sector detector

**Files:**
- Create: `agent/sector.py`
- Test: `agent/tests/test_sector.py`

**Interfaces:**
- Consumes: `amaterasu.agent.fingerprint.flat_tech(fp) -> list[str]` (existing; returns deduped lowercased tech tokens).
- Produces:
  - `SECTOR_MIN_CONFIDENCE: float` — triage's gate threshold (0.4).
  - `SECTOR_TRIGGERS: dict[str, dict[str, list[str]]]` — `{sector: {"tech_tokens": [...], "context_keywords": [...]}}`.
  - `detect_sector(fp: dict, context_text: str = "") -> list[dict]` — ranked `[{"sector": str, "confidence": float, "evidence": str}, ...]`, sorted by confidence desc; `[]` on no match. Pure (no file I/O).

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_sector.py`:

```python
from amaterasu.agent.sector import detect_sector, SECTOR_MIN_CONFIDENCE, SECTOR_TRIGGERS


def _fp(tech):
    return {"server": {"tech": tech}, "client": {}, "js": {"endpoints": []}}


def test_tech_token_hit_scores_high():
    hits = detect_sector(_fp(["Cerner"]), "")
    assert hits and hits[0]["sector"] == "healthcare"
    assert hits[0]["confidence"] == 0.7
    assert "cerner" in hits[0]["evidence"]


def test_context_keyword_hit_scores_low():
    hits = detect_sector(_fp([]), "Acme Regional Bank — online banking portal")
    assert hits and hits[0]["sector"] == "finance"
    assert hits[0]["confidence"] == 0.4


def test_both_hit_takes_bonus_and_ranks_first():
    # finance via tech (temenos) + context (bank); healthcare via context only (clinic)
    hits = detect_sector(_fp(["Temenos"]), "bank and clinic services")
    assert hits[0]["sector"] == "finance"
    assert hits[0]["confidence"] == 0.9          # 0.7 + 0.2 bonus
    assert hits[0]["confidence"] > hits[1]["confidence"]


def test_no_match_returns_empty():
    assert detect_sector(_fp(["nginx", "react"]), "generic marketing site") == []


def test_gate_threshold_value():
    assert SECTOR_MIN_CONFIDENCE == 0.4


def test_every_sector_has_both_trigger_lists():
    for sector, trig in SECTOR_TRIGGERS.items():
        assert trig["tech_tokens"] and trig["context_keywords"], sector
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_sector.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.sector`.

- [ ] **Step 3: Write the implementation**

Create `agent/sector.py`:

```python
"""Deterministic sector detection from fingerprint tokens + program context.

Maps a target to an industry vertical so triage can point the agent at the
sector baseline in RAG. Pure code, no LLM, no file I/O — `context_text` is
injected by the caller. (spec: 2026-06-27-sector-intel-rag-design.md)
"""
from __future__ import annotations

from amaterasu.agent.fingerprint import flat_tech

SECTOR_MIN_CONFIDENCE = 0.4

# sector -> {tech_tokens (matched against fingerprint tech), context_keywords
# (matched against program-context text)}. Substring match, lowercased.
SECTOR_TRIGGERS: dict[str, dict[str, list[str]]] = {
    "healthcare": {
        "tech_tokens": ["epic", "cerner", "fhir", "dicom", "openemr", "meditech",
                        "athenahealth", "nextgen", "allscripts"],
        "context_keywords": ["hospital", "clinic", "patient", "ehr", "hipaa",
                             "health", "medical", "phi", "pacs"],
    },
    "finance": {
        "tech_tokens": ["temenos", "finacle", "fiserv", "jack henry", "swift",
                        "fidessa", "aladdin"],
        "context_keywords": ["bank", "trading", "payment", "fintech", "lending",
                            "broker", "insurance", "pci"],
    },
    "ics-scada": {
        "tech_tokens": ["niagara", "tridium", "scada", "modbus", "ifix", "proficy"],
        "context_keywords": ["scada", "plc", "utility", "energy", "ics",
                            "industrial", "ot", "substation"],
    },
    "iot-soho": {
        "tech_tokens": ["hikvision", "dahua", "boa/", "routeros", "webcamxp"],
        "context_keywords": ["iot", "camera", "smart home", "soho", "firmware",
                            "surveillance"],
    },
    "government": {
        "tech_tokens": ["govcms", "civicplus", "granicus"],
        "context_keywords": ["government", "municipal", "public sector", "agency",
                            "council", "ministry", ".gov"],
    },
    "maritime-aviation-auto": {
        "tech_tokens": ["acars", "ais ", "telematics"],
        "context_keywords": ["maritime", "shipping", "aviation", "airline",
                            "automotive", "vessel", "fleet", "logistics"],
    },
}

_TECH_CONF = 0.7
_KEYWORD_CONF = 0.4
_BOTH_BONUS = 0.2


def detect_sector(fp: dict, context_text: str = "") -> list[dict]:
    """Ranked sector hits from fingerprint tech + program context. Deterministic.

    Returns [{"sector", "confidence", "evidence"}, ...] sorted by confidence
    desc; [] when nothing matches. A tech-token hit scores 0.7, a
    context-keyword hit scores 0.4, both hitting scores 0.9 (0.7 + bonus).
    """
    tech_blob = " ".join(flat_tech(fp or {}))           # already lowercased
    ctx_blob = (context_text or "").lower()
    hits: list[dict] = []
    for sector, trig in SECTOR_TRIGGERS.items():
        tech_hit = next((t for t in trig["tech_tokens"] if t in tech_blob), None)
        kw_hit = next((k for k in trig["context_keywords"] if k in ctx_blob), None)
        if not tech_hit and not kw_hit:
            continue
        if tech_hit and kw_hit:
            conf, ev = min(1.0, _TECH_CONF + _BOTH_BONUS), f"tech:{tech_hit.strip()}+ctx:{kw_hit}"
        elif tech_hit:
            conf, ev = _TECH_CONF, f"tech:{tech_hit.strip()}"
        else:
            conf, ev = _KEYWORD_CONF, f"ctx:{kw_hit}"
        hits.append({"sector": sector, "confidence": round(conf, 2), "evidence": ev})
    return sorted(hits, key=lambda h: h["confidence"], reverse=True)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_sector.py -v`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add agent/sector.py agent/tests/test_sector.py
git commit -m "feat(agent): deterministic sector detector (fingerprint tokens + context)"
```

---

## Task 3: Triage wiring — inject the RAG pointer

**Files:**
- Modify: `agent/triage.py`
- Test: `agent/tests/test_triage.py`

**Interfaces:**
- Consumes: `detect_sector`, `SECTOR_MIN_CONFIDENCE` from Task 2.
- Produces: `run_triage(host, fp, *, in_scope, provider, model=DEFAULT_MODEL, context_text="")` — new keyword-only `context_text` (default `""`). When a sector hit ≥ threshold exists, the triage prompt body gains one `SECTOR (detected, …)` line and the returned merged-signal list ends with one advisory entry `{"vuln_class": "sector-intel", "signal": <sector>, "confidence": <c>, "evidence": <ev>}`.

- [ ] **Step 1: Write the failing tests**

Add to `agent/tests/test_triage.py`:

```python
from amaterasu.agent.triage import run_triage


class _RecordingProvider:
    """Captures the prompt the triage agent is given; returns an empty class list."""
    def __init__(self):
        self.event_log = None
        self.prompts = []

    def complete(self, *args, **kwargs):
        # capture whatever prompt text is passed (positional or kw)
        text = " ".join(str(a) for a in args) + " " + " ".join(str(v) for v in kwargs.values())
        self.prompts.append(text)
        return "[]"


def test_run_triage_injects_sector_pointer_on_hit():
    fp = {"server": {"tech": ["Cerner"]}, "client": {}, "js": {"endpoints": []}}
    prov = _RecordingProvider()
    out = run_triage("portal.t.com", fp, in_scope=["*.t.com"], provider=prov,
                     context_text="regional hospital patient portal")
    blob = " ".join(prov.prompts)
    assert 'rag_search "healthcare sector baseline"' in blob
    advisory = [s for s in out if s.get("vuln_class") == "sector-intel"]
    assert advisory and advisory[0]["signal"] == "healthcare"


def test_run_triage_no_sector_when_no_match_or_no_context():
    fp = {"server": {"tech": ["nginx"]}, "client": {}, "js": {"endpoints": []}}
    prov = _RecordingProvider()
    out = run_triage("api.t.com", fp, in_scope=["*.t.com"], provider=prov)  # context_text="" default
    blob = " ".join(prov.prompts)
    assert "SECTOR (detected" not in blob
    assert not [s for s in out if s.get("vuln_class") == "sector-intel"]
```

> Note: if the existing `run_triage` tests use a different fake-provider shape, mirror that shape instead of `_RecordingProvider` — the goal is to (a) capture the prompt text and (b) return a non-list/empty so the merge path runs. Check `agent/tests/test_triage.py` lines 22–35 and the `FakeProvider` used there; reuse it and just add prompt capture if it already records calls.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_triage.py -k sector -v`
Expected: FAIL — `run_triage()` got an unexpected keyword `context_text` (or no pointer in prompt).

- [ ] **Step 3: Modify `triage.py`**

Add the import near the top (after the existing personas import):

```python
from amaterasu.agent.sector import detect_sector, SECTOR_MIN_CONFIDENCE
```

Replace `_body` with a sector-aware version:

```python
def _body(host: str, fp: dict, det: list[dict], sector: dict | None = None) -> str:
    body = (f"Triage host https://{host}/.\n"
            f"FINGERPRINT: {fp}\n"
            f"DETERMINISTIC SIGNALS (confirm/drop/extend these): {det}\n")
    if sector:
        body += (f'SECTOR (detected, conf {sector["confidence"]}): {sector["sector"]} — '
                 f'before ranking, rag_search "{sector["sector"]} sector baseline" for '
                 f'sector protocols/ports/vendors/dorks/severity.\n')
    return body + ("Probe lightly (read-only, via Burp), then return the suspected "
                   "classes as the JSON array described in your persona.")
```

Replace `run_triage` with:

```python
def run_triage(host: str, fp: dict, *, in_scope: list[str], provider,
               model: str = DEFAULT_MODEL, context_text: str = "") -> list[dict]:
    det = deterministic_signals(fp)
    # host contributes to keyword detection (spec §4.4) — e.g. "patientportal.x.com"
    hits = [h for h in detect_sector(fp, f"{context_text} {host}")
            if h["confidence"] >= SECTOR_MIN_CONFIDENCE]
    sector = hits[0] if hits else None
    res = run_agent("triage", _body(host, fp, det, sector), in_scope,
                    provider=provider, model=model, max_turns=TRIAGE_MAX_TURNS)
    agent = res["data"] if isinstance(res["data"], list) else []
    merged = merge_suspected(det, agent)
    if sector:
        # advisory only: vuln_class "sector-intel" intentionally routes to NO hunt
        # skill (skill_dir_for finds nothing). It carries the RAG pointer downstream.
        merged.append({"vuln_class": "sector-intel", "signal": sector["sector"],
                       "confidence": sector["confidence"], "evidence": sector["evidence"]})
    return merged
```

- [ ] **Step 4: Run the sector tests, then the whole triage file**

Run: `python3 -m pytest agent/tests/test_triage.py -v`
Expected: PASS — new sector tests pass AND the pre-existing triage tests still pass (backward-compat: `context_text` defaults to `""`).

- [ ] **Step 5: Commit**

```bash
git add agent/triage.py agent/tests/test_triage.py
git commit -m "feat(agent): triage injects sector RAG pointer + advisory signal on detection"
```

---

## Task 4: Orchestrator — load program context, thread to triage

**Files:**
- Modify: `agent/orchestrator.py`
- Test: `agent/tests/test_orchestrator.py` (add a `_read_context` test; if no such file/pattern exists, create `agent/tests/test_read_context.py`)

**Interfaces:**
- Consumes: `run_triage(..., context_text=...)` from Task 3.
- Produces: `_read_context(scope) -> str` (module-level helper next to `_read_scope`); `run(...)` gains keyword-only `context_text: str = ""` and passes it to its `run_triage` call; `main()` computes `context_text = _read_context(args.scope)` and passes it into `run(...)`.

- [ ] **Step 1: Write the failing test**

Add to `agent/tests/test_orchestrator.py` (or new `agent/tests/test_read_context.py`):

```python
from amaterasu.agent.orchestrator import _read_context


def test_read_context_concatenates_known_files(tmp_path):
    (tmp_path / "CONTEXT.md").write_text("Regional hospital EHR portal.")
    (tmp_path / "program.txt").write_text("*.hospital.example\n")
    blob = _read_context(tmp_path)
    assert "hospital" in blob.lower()
    assert "ehr" in blob.lower()


def test_read_context_missing_dir_or_files_is_empty():
    assert _read_context("/nonexistent/path/xyz") == ""


def test_read_context_file_path_not_dir_returns_empty(tmp_path):
    f = tmp_path / "program.txt"
    f.write_text("*.x.com\n")
    assert _read_context(f) == ""   # a file, not a program dir -> no context
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k read_context -v`
Expected: FAIL — `_read_context` not defined.

- [ ] **Step 3: Add `_read_context` and thread it through**

In `agent/orchestrator.py`, add next to `_read_scope` (near the bottom of the file):

```python
def _read_context(scope) -> str:
    """Concatenate program-context text from a scope DIR for sector detection.

    Reads whichever of CONTEXT.md / 00-scope.md / program.txt exist (each capped),
    for keyword-based sector hints. A non-dir scope (bare patterns file) yields "".
    """
    p = Path(scope)
    if not p.is_dir():
        return ""
    parts: list[str] = []
    for name in ("CONTEXT.md", "00-scope.md", "program.txt"):
        f = p / name
        if f.exists():
            parts.append(f.read_text(encoding="utf-8", errors="ignore")[:4096])
    return "\n".join(parts)
```

Add the parameter to `run()` — change its signature line to include `context_text`:

```python
def run(apex_host: str, *, in_scope: list[str], out_scope: list[str] | None = None,
        base: Path = TARGETS_DIR, provider, runner_fn, query_fn,
        seed_surface: list[dict] | None = None, model: str | None = None,
        max_hunts: int = MAX_HUNTS, phases: list[str] | None = None,
        tier: str = "core", fingerprint_workers: int = 8,
        event_log: EventLog | None = None,
        egress: str = "off",
        context_text: str = "",
        vpn_check_fn=None) -> Apex:
```

Find the `run_triage(...)` call (around line 248) and add `context_text=context_text` to it:

```python
            suspected = triage_mod.run_triage(sub["host"], sd.state.get("fingerprint", {}),
                                              in_scope=in_scope, provider=provider,
                                              model=pick("triage", ...),  # keep existing args
                                              context_text=context_text)
```

> Keep every existing argument to that `run_triage` call exactly as-is; only add the trailing `context_text=context_text`. (Open the file and append the kwarg to the real call — do not retype the other args from memory.)

In `main()`, after `in_scope = _read_scope(args.scope)` (line ~446) add:

```python
    context_text = _read_context(args.scope)
```

and add `context_text=context_text` to the `run(args.apex, ...)` call (around line 495), keeping all existing kwargs:

```python
        apex = run(args.apex, in_scope=in_scope, base=out_base, provider=provider,
                   # ... all existing kwargs unchanged ...
                   context_text=context_text)
```

- [ ] **Step 4: Run the context tests + the orchestrator suite**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -v`
Expected: PASS — new `_read_context` tests pass and existing orchestrator tests still pass (new params are optional with safe defaults).

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(agent): orchestrator loads program context + threads it to triage"
```

---

## Task 5: End-to-end + umbrella integration

**Files:**
- Modify: `agent/tests/test_sector.py` (add the E2E chain test)

**Interfaces:**
- Consumes: everything from Tasks 1–4 (the reference skill, `detect_sector`, the triage pointer, `_read_context`).
- Produces: proof the full chain (program context → detect → triage pointer) runs with fakes, the skill ingests + symlinks, and the suite is green.

- [ ] **Step 1: Write the E2E chain test**

Add to `agent/tests/test_sector.py`:

```python
def test_end_to_end_context_to_triage_pointer(tmp_path):
    """Program context -> _read_context -> detect_sector -> triage pointer."""
    from amaterasu.agent.orchestrator import _read_context
    from amaterasu.agent.triage import run_triage

    (tmp_path / "CONTEXT.md").write_text("Acme Bank — retail online banking platform.")
    ctx = _read_context(tmp_path)

    fp = {"server": {"tech": ["Temenos"]}, "client": {}, "js": {"endpoints": []}}

    class _Prov:
        event_log = None
        def __init__(self): self.prompts = []
        def complete(self, *a, **k):
            self.prompts.append(" ".join(str(x) for x in a) +
                                " ".join(str(v) for v in k.values()))
            return "[]"

    prov = _Prov()
    out = run_triage("bank.t.com", fp, in_scope=["*.t.com"], provider=prov, context_text=ctx)
    blob = " ".join(prov.prompts)
    assert 'rag_search "finance sector baseline"' in blob          # tech+ctx -> finance
    assert any(s.get("vuln_class") == "sector-intel" and s["signal"] == "finance" for s in out)
```

- [ ] **Step 2: Run the E2E test**

Run: `python3 -m pytest agent/tests/test_sector.py::test_end_to_end_context_to_triage_pointer -v`
Expected: PASS.

- [ ] **Step 3: Confirm the skill ingests (fake embedder, no model download)**

Run from the PARENT dir:

```bash
python3 -c "
from amaterasu.rag.ingest import ingest_corpus
class E:
    def encode(self, texts): return [[0.0] for _ in texts]
class S:
    n=0
    def upsert(self, chunks, vecs): S.n+=len(chunks)
n = ingest_corpus(E(), S(), writeback=False)
print('chunks ingested:', n); assert n > 0
"
```

Expected: `chunks ingested: <N>` (N > 0, no `skip`/malformed warning for `sector-intel-reference`).

- [ ] **Step 4: Confirm the skill symlinks into the plugin layout**

Run from the PARENT dir: `python3 -m amaterasu.plugin.assemble`
Then from inside the repo:

```bash
test -e skills/sector-intel-reference/SKILL.md && echo "OK symlink" || echo "MISSING"
```

Expected: `OK symlink`.

- [ ] **Step 5: Full suite**

Run: `python3 -m pytest agent/tests arsenal/tests rag/tests plugin/tests -q`
Expected: all green.

- [ ] **Step 6: Commit**

```bash
git add agent/tests/test_sector.py
git commit -m "test(agent): E2E — program context routes to sector RAG pointer"
```

---

## Self-Review notes (for the executor)

- **Spec coverage:** §3 units → Task 1 (corpus), Task 2 (`agent/sector.py`), Task 3 (triage wiring), Task 4 (context loader), Task 5 (tests/E2E). §4.1 frontmatter → Task 1 frontmatter + test. §4.2 detector contract → Task 2. §4.3 pointer + advisory + no-class-biasing → Task 3. §4.4 `_read_context` → Task 4. §6 testing → Tasks 1–5. §5 guardrails → Global Constraints + the `context_text=""` defaults.
- **Backward-compat is load-bearing:** `context_text` defaults to `""` on both `run_triage` and `run`; every pre-existing caller/test must keep passing untouched. Tasks 3 & 4 Step 4 explicitly re-run the existing files.
- **Advisory routing:** `sector-intel` is deliberately NOT a hunt class; do not add it to `personas.TRIAGE_TECH_RULES` or `_SKILL_ALIASES`. It must find no skill via `skill_dir_for`.
- **No new port scanner, no scripts, no vuln-class biasing** — if a task tempts you toward any of these, stop; they are explicitly out of scope (spec §7).
- **Type consistency:** `detect_sector` returns dicts keyed `sector`/`confidence`/`evidence`; the triage advisory remaps `sector`→`signal` and keeps `confidence`/`evidence`, adding `vuln_class: "sector-intel"`. The skill dir name, `fm["name"]`, `doc_id`, `capability_id` are all the literal `sector-intel-reference`.
