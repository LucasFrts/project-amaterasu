# amaterasu — Sector Intel (RAG-backed) Design

> External-projects integration **item 3** (recon-skills Lane A4). Spec parent:
> `docs/superpowers/specs/2026-06-26-external-projects-integration-design.md` §3.A Lane A4.

## 1. Goal

Give amaterasu's hunt pipeline **conditional sector awareness**: when a target maps
to a known industry vertical (healthcare, finance, ICS/SCADA, …), the agent learns
the sector's typical attack surface — protocols, ports, vendor/product tells,
sector-specific google-dorks, and severity-escalation rules — and uses it to hunt
smarter.

The dense sector reference lives in **RAG**, not inlined into every prompt. A small
**deterministic detector** maps a target → sector label(s); triage then injects a
one-line pointer that *teaches the agent to `rag_search` the sector baseline on
demand*. This keeps prompts token-thrifty while making the agent more accurate.

This is **conditional enrichment of triage, NOT a sweep / mass-recon mode.**

## 2. Source & Scope Reality (why this design diverges from the parent spec)

The parent spec (§3.A Lane A4) assumed "~25 `recon-*` sector skills" + "48 executable
scripts." Audit of `/home/lucas/projects/bug-bounty/recon-skills` found:

- The `recon/*` dirs are **technique** skills (api-noauth-hunt, jwt-attack, …), not
  industry verticals. The only vertical dirs (`recon-carpet-cleaning`,
  `recon-solar-installers`) are toy SMB demos — low value.
- The **genuine** sector intel is concentrated in one dense reference:
  `redteam/offensive-osint/references/sector-notes.md` — 6 real verticals with
  ports/protocols/vendors/CVE-hints/dorks/severity. **This is the source corpus.**
- Only 7 scripts exist (not 48); ~5 are mass-recon/sector-sweep (parent spec rules
  these OUT) or redundant with leaklens (`scan_js.py`, `secret_scan.py`). At most 1–2
  survive a gate. **Decision: scripts are dropped from this item** — not worth a lane.

So item 3 = the sector-intel lookup only, RAG-backed.

## 3. Architecture

Five units, each independently testable:

| Unit | File | Responsibility |
|---|---|---|
| Sector reference corpus | `arsenal/skills/sector-intel-reference/SKILL.md` | The dense per-vertical intel, distilled from `sector-notes.md`. RAG-ingestable + plugin-symlinked. |
| Deterministic detector | `agent/sector.py` (new) | `SECTOR_TRIGGERS` map + `detect_sector(fp, context_text)` → ranked sector hits. No LLM. |
| Triage wiring | `agent/triage.py` (modify) | Accept `context_text`; on a hit, inject the RAG pointer line into the triage prompt + carry the sector into merged signals. |
| Context loader | `agent/orchestrator.py` (modify) | `_read_context(scope)` → text blob from the scope dir; passed to triage. |
| Tests | `agent/tests/test_sector.py` (new), `agent/tests/test_triage.py` (modify), `arsenal/tests/test_sector_intel_skill.py` (new) | Detector units, triage pointer-injection, skill frontmatter/parse, E2E. |

### Data flow

```
scope dir ──_read_context()──▶ context_text ─┐
                                             ├─▶ detect_sector(fp, context_text) ─▶ [{sector,confidence,evidence}]
fingerprint ─────────────────────────────────┘                                          │
                                                                                         ▼
                                       triage._body() appends:  SECTOR (detected): healthcare —
                                       rag_search "healthcare sector baseline" …  (only if conf ≥ threshold)
                                                                                         │
                                                          triage agent / hunt persona ──┴─▶ rag_search on demand → full intel from RAG
```

The detector is deterministic and cheap; the **expensive** intel (the full vertical
reference) is fetched from RAG **only when the agent chooses to**, on a confirmed
sector hit. That is the token win.

## 4. Component Detail

### 4.1 Sector reference corpus — `arsenal/skills/sector-intel-reference/SKILL.md`

Distilled (not copied) from `sector-notes.md` §47. One `## <Sector>` section per
vertical, each covering: **protocols & ports**, **vendor/product tells** (with known
CVE-history note), **google-dorks**, **severity-escalation rules**, and **probing
cautions**. Verticals:

1. Healthcare — DICOM/HL7/FHIR, Epic/Cerner/Athenahealth/Meditech, PHI→CRITICAL.
2. Finance — SWIFT/FIX, Temenos/Finacle/Fiserv/Jack Henry, account-data→CRITICAL.
3. ICS / SCADA / OT — Modbus/BACnet/S7/DNP3/EtherNet-IP, Niagara/Honeywell/GE.
   **Carries the explicit caution: no active probing without RoE + OT coordination.**
4. IoT / Consumer / SOHO.
5. Government.
6. Maritime / Aviation / Automotive.

Plus a short **universal caveat** (most recon generalizes; sector intel is additive,
not a substitute) and a note that ICS active probing is gated.

**Frontmatter (amaterasu schema, required for RAG ingest):**
`name: sector-intel-reference` (== dir), `doc_id`, `capability_id` (both == name),
`category: reference`, `vuln_class: recon`, `impact_tier: 3`, `description`,
`sources: [recon-skills (MIT) — offensive-osint/references/sector-notes.md]`,
`tags: []`.

No code change is needed for ingest/assembly — RAG auto-ingests `arsenal/skills/**`
and `plugin/assemble.py` symlinks every skill dir (proven by item 2's
`attack-patterns-reference` / `google-dorks-catalog`).

### 4.2 Deterministic detector — `agent/sector.py` (new)

```python
SECTOR_TRIGGERS: dict[str, dict[str, list[str]]] = {
  "healthcare": {"tech_tokens": ["epic", "cerner", "fhir", "dicom", "openemr", "meditech"],
                 "context_keywords": ["hospital", "clinic", "patient", "ehr", "hipaa", "health"]},
  "finance":    {"tech_tokens": ["temenos", "finacle", "fiserv", "jack henry", "swift"],
                 "context_keywords": ["bank", "trading", "payment", "fintech", "lending", "broker"]},
  "ics-scada":  {"tech_tokens": ["niagara", "tridium", "hmi", "scada"],
                 "context_keywords": ["scada", "modbus", "plc", "utility", "energy", "ot", "industrial"]},
  "iot-soho":   {...},
  "government": {...},
  "maritime-aviation-auto": {...},
}
```

`detect_sector(fp: dict, context_text: str) -> list[dict]`:
- Lowercases `fingerprint.flat_tech(fp)` tokens + the host string, and `context_text`.
- For each sector: a **tech-token** substring hit scores high (e.g. 0.7); a
  **context-keyword** hit scores low (e.g. 0.4); both hitting → max + small bonus.
- Returns hits sorted by confidence desc, each `{sector, confidence, evidence}` where
  `evidence` names the matched token/keyword. No hit → `[]`.
- Pure function; `context_text` is injected (no file I/O inside) → fully unit-testable.
- A module constant `SECTOR_MIN_CONFIDENCE` (e.g. 0.4) is the gate triage applies.

The detector **only** consumes existing fingerprint tokens + context text. **No new
port scanner is added** — ICS/SCADA port detection (Modbus:502 etc.) is reachable
only via context keywords here; port-scan-based detection is explicitly future work.

### 4.3 Triage wiring — `agent/triage.py` (modify)

- `run_triage(host, fp, *, in_scope, provider, model, context_text="")` — new
  keyword-only `context_text`, default `""` (backward-compatible).
- After computing `det`, call `detect_sector(fp, context_text)`; take hits with
  `confidence >= SECTOR_MIN_CONFIDENCE`.
- `_body` gains a sector argument; when a sector is present it appends one line:
  ```
  SECTOR (detected, conf 0.7): healthcare — before ranking, rag_search
  "healthcare sector baseline" for sector protocols/ports/vendors/dorks/severity.
  ```
  Multiple hits → list the top sector only (highest confidence) to stay terse.
- The detected sector is carried into the returned merged signals as a single
  **advisory** entry `{"vuln_class": "sector-intel", "signal": "<sector>",
  "confidence": <c>, "evidence": "<...>"}` so the downstream hunt persona also sees
  the pointer. It is advisory only — `sector-intel` is **not** a hunt vuln-class and
  routes to no hunt skill (it will not match `skill_dir_for`; that is intended).

**No vuln-class biasing.** The sector never injects suspected exploit classes
(rejected approach C). It supplies intel + a retrieval pointer; the agent decides.

### 4.4 Context loader — `agent/orchestrator.py` (modify)

`_read_context(scope) -> str`: if `scope` is a dir, concatenate the text of whichever
of `CONTEXT.md`, `00-scope.md`, `program.txt` exist (size-capped, e.g. first ~4 KB
each); always append the apex host string. Missing files → skipped. Returns `""` when
nothing is available (detector then relies on fingerprint tokens alone). Called once
per run; the blob is passed into each `run_triage(...)` call.

## 5. Constraints & Guardrails

- **Additive only.** New files (`agent/sector.py`, the reference skill, new tests);
  `triage.py`/`orchestrator.py` changes are additive (new optional param, new helper,
  appended prompt line) — no existing behavior removed. `context_text` defaults to
  `""` so every existing `run_triage` caller and test keeps working unchanged.
- **Deterministic.** Detection is pure code (the design philosophy: LLM only where
  judgment is unavoidable). The LLM's only new input is a retrieval *pointer*.
- **Token-thrifty.** The full sector corpus is never inlined; it is fetched from RAG
  on demand. The triage prompt grows by at most one line.
- **Not a sweep.** No mass-recon, no sector target-compilation, no new scanning. Pure
  conditional triage enrichment on a per-host basis.
- **Source attribution.** The reference skill's `sources:` frontmatter names the
  recon-skills (MIT) origin file.
- **ICS safety.** The corpus preserves the "no active ICS/SCADA probing without RoE +
  OT coordination" caution verbatim in intent.
- **Scripts dropped** (see §2). Not in scope for this item.

## 6. Testing

- `agent/tests/test_sector.py` (new): `detect_sector` — tech-token hit (healthcare via
  `cerner`), context-keyword hit (finance via `bank`), both-hit ranking/bonus, no-hit
  returns `[]`, confidence ordering, `evidence` names the match.
- `agent/tests/test_triage.py` (modify): with a healthcare fingerprint + context, the
  triage prompt body contains the `rag_search "healthcare sector baseline"` pointer and
  the merged signals include the `sector-intel` advisory entry; with no sector match,
  the body has no SECTOR line and signals carry no `sector-intel` entry (backward-compat
  when `context_text=""`).
- `arsenal/tests/test_sector_intel_skill.py` (new): the reference skill parses via
  `rag.ingest.parse_md`, carries the required frontmatter keys, `impact_tier == 3`,
  names all 6 verticals, and is non-trivial (min length).
- E2E (in `test_sector.py` or `test_triage.py`): healthcare fingerprint + context →
  `detect_sector` → triage body carries the RAG pointer → proves the chain end-to-end
  with fakes (no model download, no network).
- Full suite green: `python3 -m pytest agent/tests arsenal/tests rag/tests plugin/tests`.

## 7. Out of Scope

- Industry-sector **target compilation / mass recon** (recon-skills `sector-recon-
  methodology`, `sector-discovery-mass-recon`) — that is the sweep mode the parent spec
  forbids.
- **Script→tool wraps** (parent spec Lane A4 second half) — dropped per §2.
- **Port-scan-based** sector detection (Modbus/BACnet/S7 port fingerprinting) — future;
  this item detects from existing web-tech tokens + context keywords only.
- **Vuln-class biasing** from sector — intel + pointer only, no class injection.
- hexstrike CVE matcher / heuristics — that is item 4.
