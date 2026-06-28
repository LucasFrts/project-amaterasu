# Arsenal Value Extraction — Design (external-projects item 5)

**Status:** approved 2026-06-28
**Depends on:** items 1–4 merged (recon-skills, leaklens, hexstrike-ai). Last roadmap item.
**Source project:** `bug-bounty/Arsenal` (ARS3NAL) — **GPL-3.0**, Fastify + SQLite + Vite/TS, offline-first pentest reference app.

## 1. Problem & framing

Arsenal is the 4th and final sibling project to absorb. It is **GPL-3.0**; amaterasu is
MIT. **No Arsenal content or code may be copied** — that would relicense amaterasu.

The integration rule (same NEW/ENRICH/REDUNDANT gate as items 2–3) plus the GPL
constraint forces a sharper question than "what to extract": *what does Arsenal do well
that amaterasu lacks, that we can re-author originally (GPL-clean) from permissive
upstreams or as clean-room reference-based code?*

A full content audit (checklists, 23-class research reference, 63 payload categories,
110 scripts, command builder, GTFOBins, reverse shells, wordlist/Burp refs) against
amaterasu's existing surface (69 skills incl. `payloads-waf-bypass`, `web-vuln-reference`,
`attack-patterns-reference`; 37 `runner.py` tools; ~50 `dependencies/` scripts; leaklens;
`tool_playbook.py`) yields:

| Arsenal content | Verdict |
|---|---|
| **Operational checklists** (terse per-vuln `- [ ]` tick-off) | **GENUINE GAP** — a coverage-audit *form* the prose hunt skills lack. |
| `research.md` 23-class deep reference | REDUNDANT (69 skills + `web-vuln-reference`). |
| **Payloads** (63 cat, curated from PayloadsAllTheThings = MIT) | Mostly REDUNDANT; a few **orphan classes** lack a home skill. Pull from MIT upstream, never Arsenal. |
| **Scripts** (110, "all original code" = GPL) | ~90% REDUNDANT vs runner+dependencies; **4 genuine probe gaps**. GPL → reference-based re-author only. |
| Command builder | REDUNDANT (`tool_playbook.py`, hexstrike port). |
| GTFOBins / reverse shells / Burp / wordlist refs | OUT (post-exploit / out of web-bb scope, or redundant). |

The extractable value = **(a)** the checklist form, **(b)** payloads for orphan classes
from the MIT upstream, **(c)** 4 probe utilities re-authored clean-room.

## 2. Goals / non-goals

**Goals**
- Add the operational-checklist coverage-audit form as a tier-3 RAG reference skill.
- Cover the highest-yield orphan payload classes (no home skill) from PayloadsAllTheThings (MIT).
- Re-author 4 genuine probe-utility gaps as scope-gated, tested amaterasu tools.
- Zero GPL contamination; precise attribution.

**Non-goals (YAGNI / OUT)**
- No copying of any Arsenal text or code.
- No priv-esc / Windows / Active Directory / post-exploitation checklists (out of web-bb scope; item-3 precedent).
- No GTFOBins, reverse-shell catalog, command-builder data, Burp/wordlist refs (redundant or out of scope).
- No re-implementation of the ~90% redundant scripts (OOB loggers, JWT tools, JS miners, mass-checks, recon chains, cloud/bucket — all already in runner/leaklens/dependencies).
- No `personas.py` / `orchestrator.py` / `config.py` edits in Phase 1.

## 3. Architecture — two phases, never mixed in a commit

The design is **phased** so the content additions stay code-free (like items 2–5A) and
the probe code lands separately.

### Phase 1 — content only (no code/routing change)

**Part A — NEW `arsenal/skills/vuln-test-checklists/SKILL.md`**
- Tier-3 RAG reference skill (`impact_tier: 3`, `vuln_class: recon`, `category: methodology`),
  full `_REQUIRED_FM` frontmatter so `rag.build ingest` indexes it.
- rag_search-reached, **not** auto-routed (no `TRIAGE_TECH_RULES` wiring) — matches the
  shipped `attack-patterns-reference` / `google-dorks-catalog` / `pentest-playbook` pattern.
- Body: one terse `- [ ]` tick-off section per **web-bb class** (~25): SQLi, XSS, SSRF,
  SSTI, IDOR, CSRF, command-injection, LFI/traversal, XXE, deserialization, JWT, OAuth/SAML,
  ATO, business-logic, race, CORS, open-redirect, request-smuggling, GraphQL, NoSQL,
  prototype-pollution, API-key-leaks, brute/rate-limit, clickjacking, CRLF — plus the
  orphan classes from Part B.
- Each checklist = the *vector-coverage* form (input points → probes → bypass variants),
  authored originally. Purpose: the hunt/validate agent self-audits "did I test every
  vector?" — complementary to, not duplicating, the prose hunt skills.

**Part B — orphan-class payloads (folded into the same skill)**
- Orphan = a real web-bb class with **no dedicated amaterasu skill**. The four highest-yield
  get a checklist section that *also embeds core payloads* (the skill is their home):
  **CSPT** (client-side path traversal), **mass-assignment**, **dom-clobbering**, **orm-leak**.
- Payloads sourced from **PayloadsAllTheThings (MIT)**, re-expressed; Arsenal never a source.
- Remaining orphans (xpath, xslt, css/csv-injection, latex, java-rmi, ReDoS, gwt) =
  checklist-line mention only, no payload block (YAGNI).

**Part A/B testing:** existing `arsenal/tests/test_recon_skills_extraction.py` harness —
`_assert_new_skill("vuln-test-checklists", expect_tier=3, min_chars=1800)` (sibling floor) + an ingestability
assertion (`parse_md` + `build_chunks(fm, body, "arsenal")`). No code path changes.

### Phase 2 — probe utilities (new code, clean-room reference-based)

4 new probes. For each: **read Arsenal's implementation for the *approach* only, then
write amaterasu's own code** (no copy). Each lands under `dependencies/`, is registered in
the `arsenal/runner.py` catalog and `dependencies/external_arsenal.sh`, runs behind the
deterministic **scope gate** + **egress** layer, with `passive`/`active` class and `--confirm`
semantics matching siblings. Each ships unit tests in `arsenal/tests/`.

1. **`sspp_probe`** — server-side prototype pollution. Sends crafted polluting JSON
   (`__proto__` / `constructor.prototype` keys) and detects the status-510 / behavioral-change
   tell. `active`. (amaterasu has the `prototype-pollution` skill = knowledge, but no probe.)
2. **`response_differ`** — baseline-vs-payload comparator (status / length / time /
   similarity). A shared utility other probes + the agent can call. Extends/uses the existing
   `dependencies/waf_response_analyzer.py` rather than duplicating it. `passive` (no attack traffic of its own).
3. **`origin_ip_unmask`** — candidate origin IPs behind a CDN via crt.sh history + passive
   DNS history + favicon-hash (Shodan-compatible) pivot, verified with `curl --resolve` diff.
   `passive` recon.
4. **`cspt_finder`** — client-side path-traversal reflection finder (crawl → detect
   path-segment reflection into `fetch`/XHR/`<script src>`). `active`. Pairs with the Part B CSPT payloads.

**Phase 2 testing:** per-tool unit tests (deterministic, mock HTTP) + `runner doctor`
catalog registration check. Scope-gate enforcement covered by the existing gate tests.

## 4. Interfaces & boundaries

- **`vuln-test-checklists` skill** — input: `rag_search` query during hunt/validate planning.
  Output: the matching class's coverage checklist (+ payloads for the 4 orphan classes).
  Depends on: nothing (static markdown; RAG indexes it). No routing.
- **Each probe** — input: `--target <url>` (+ tool-specific flags), `--egress`, `--confirm`.
  Output: structured findings to stdout (JSON where a consumer exists). Depends on: scope gate,
  egress, `external_arsenal.sh` `_have <tool>` registry. Communicates results via the runner,
  not by mutating shared state.
- `response_differ` is a library-style util: importable by the other probes; also a CLI.

## 5. Attribution & licensing (binding)

- **NOTICE** gains an inspiration note: *"Arsenal (github.com/inflictx/Arsenal, GPL-3.0) —
  consulted as a feature/coverage map and probe-approach reference only. No code or content
  copied. Checklist form and probes authored originally for amaterasu; payload corpus from
  PayloadsAllTheThings (MIT)."*
- Each orphan payload block: `> Source: PayloadsAllTheThings (MIT)`.
- Each probe header comment: `# Approach referenced from Arsenal (GPL-3.0); implementation original (clean-room).`
- amaterasu stays MIT. No GPL code or text enters the tree.

## 6. Risks & mitigations

- **GPL bleed** — mitigated by clean-room rule (read approach, not code), MIT-upstream
  payloads, and explicit per-artifact attribution. Reviewer checks no Arsenal strings copied.
- **Redundancy creep** — Part B gap-checked against skill dirs (orphans confirmed homeless);
  Phase 2 gap-checked against the 37-tool catalog + dependencies (4 confirmed absent).
- **Scope/safety** — every probe rides the same scope-gate + egress + confirm path as
  existing tools; no probe ships without gate enforcement + tests.
- **Phase bleed** — Phase 1 commits touch only `.md` + the test file; Phase 2 commits touch
  only code + tests. The plan enforces the split.

## 7. Acceptance

- `vuln-test-checklists` skill exists, passes `_assert_new_skill` + ingestability, reachable
  via `rag_search`; 4 orphan classes carry MIT payloads.
- 4 probes registered in `runner.py` (visible in `runner list`), pass unit tests + `runner doctor`,
  enforce scope gate, attributed clean-room.
- NOTICE updated. Full suite green (`arsenal/tests rag/tests agent/tests plugin/tests`).
- Memory item 5 closes (5a content + 5b probes).

## 8. Self-review notes

- Decomposition: Part A (form), Part B (orphan payloads), Phase 2 (4 isolated probes) —
  each independently testable with a clear interface; no unit reads another's internals.
- YAGNI applied: dropped priv-esc/AD checklists, ~90% redundant scripts, GTFOBins, command
  builder, reverse shells, 10 low-value orphan classes.
- No contradictions: Phase 1 is content-only and Phase 2 is code-only by construction; the
  plan phases the commits accordingly.
