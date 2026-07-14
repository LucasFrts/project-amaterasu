# Spec 2 (detailed) — KB-Grounded Vuln-Class Matching

**Date:** 2026-07-14
**Status:** Approved for planning
**Parent design:** `2026-07-14-vuln-class-breadth-design.md`
**Depends on:** none (Spec 1 recommended first for metric, not a hard dep)
**Out of scope:** selection quota (Spec 3), parallel hunts (Spec 4). This spec only
changes *which classes become leads for a given scenario*, not *how many are hunted
or in what order or concurrency*.

---

## 1. Goal

Widen the vuln-class vocabulary the hunter can reach, and make the
scenario→class matching reflect **real documented vectors** from the knowledge
base — classic scenarios **plus** advanced alternatives — instead of the current
naive hardcoded subset.

Concretely, after this spec:
- A React/Next app surfaces `rce` (SSR/deserialization) and `supply-chain`, not
  just `xss`/`prototype-pollution`.
- A body-accepting endpoint surfaces `deserialization`, not just `sqli`/`nosqli`.
- Every host gets an **always-on** baseline (`security-misconfig`,
  `info-disclosure`, `cors`, `host-header`) regardless of fingerprint.
- An LLM/AI endpoint surfaces `prompt-injection` and its documented chains.
- At run time, the target's actual scenario is grounded against the KB to propose
  extra classes the static rules missed (bounded).

## 2. Current state (what we change)

Two deterministic rule tables gate the class vocabulary:

| table | file:sym | granularity | emits today |
|---|---|---|---|
| tech rules | `agent/personas.py:113` `TRIAGE_TECH_RULES` | host fingerprint | ~10 tech→class rules |
| endpoint matrix | `agent/endpoint_matrix.py:81` `_raw_classes` | endpoint path/param/method | lfi, ssti, ssrf, open-redirect, idor, xss, sqli, nosqli, csrf, business-logic, auth-bypass, xxe |

The class→skill bridge already exists (`agent/personas.py:51` `skill_dir_for` +
`_SKILL_ALIASES`) and reaches all 67 skills — so widening the *rules* is what
unlocks the catalog; the skill plumbing already supports it. Classes emitted by a
rule are skill-filtered (`endpoint_matrix.py:121`) so an unknown class is dropped,
never dispatched — this safety property is preserved.

## 3. KB grounding evidence (rules are cited, not guessed)

Mined from the RAG (`bbd` = bugbountydaily, `ws` = watchstack-cve, `arsenal` =
skills). These drive the enriched rules in §5:

| scenario | classic vector | documented alternative (source) |
|---|---|---|
| React / Next / Angular | xss, prototype-pollution | **rce via deserialization** — *React2Shell, CVE-2025-55182* (bbd/ws); **supply-chain** via GH Actions on Angular (bbd) |
| body-accepting endpoint | sqli, nosqli | **deserialization → rce/auth-bypass/sqli/path-traversal** (arsenal claude-red/insecure-deserialization) |
| template / render context | — | **ssti → rce** advanced ("Limitations are just an illusion", bbd) |
| prototype-pollution present | client dom | **→ rce gadget chains** (jQuery intigriti, bbd; XWiki sandbox RCE, ws) |
| SSRF param | ssrf | **→ internal rce / cloud metadata / gopher-redis** (arsenal ssrf-hunting t1) |
| LLM / AI endpoint | — | **prompt-injection → rce/ssrf/sqli** (SQLBot Text2SQL RCE ws; "How to Hack AI Agents" bbd) |
| package manifest / CI / .git / .env | — | **supply-chain + info-disclosure** (GitOops CI/CD bbd; "Fortune 500 hidden supply chain" bbd) |
| any host | partial | **always-on**: security-misconfig, info-disclosure, cors, host-header |

## 4. Applicability model

Every catalog class carries one **applicability tier**:

- `always-on` — emitted as a host-level lead on every in-scope host regardless of
  fingerprint. Small, cheap, near-universal classes.
- `tech-conditional` — emitted when a fingerprint token matches (extends
  `TRIAGE_TECH_RULES`).
- `endpoint-conditional` — emitted when a path/param/method signature matches
  (extends `endpoint_matrix._raw_classes`).
- `kb-proposed` — not emitted by any static rule; can only be added by the runtime
  feeder (§6) when the KB says this stack has documented vectors for it.

A class may appear in multiple tiers (e.g. `rce` is endpoint-conditional on cmd
params AND tech-conditional on React AND kb-proposed for exotic stacks).

## 5. Part 2a — enrich the deterministic rules (design-time, grounded)

### 5.0 Additive principle (non-negotiable)

Enrichment is **strictly additive**. Every classic, clear, high-signal rule is
KEPT or ADDED; advanced/alternative vectors are appended as EXTRA leads, never as
replacements, and carry lower confidence so they act as a secondary alert rather
than crowding out the obvious ones.

Worked example — **RCE**:
- KEEP/ADD the classic clear signals: a **command-like param** (`cmd`, `exec`,
  `command`, `run`, `ping`, `host`, `ip`, `dns`, `query`, `code`) → `rce` /
  `command-injection` (t1); a **file-upload endpoint** (multipart, `/upload`,
  `file`/`avatar`/`attachment` params) → `file-upload` (t1) + `rce` (t2).
- THEN append the KB alternatives from §3: deserialization body, SSTI render
  context, prototype-pollution gadget, SSRF→internal, React SSR (all lower conf).

Note: the *current* `_raw_classes` has **no `rce`/`command-injection` rule and no
`file-upload` rule at all** — so the classic signals are among the additions here,
not just the advanced ones. Same additive rule holds for every class: classic
clear signal first, KB alternatives as extra alerts.

### 5.1 `TRIAGE_TECH_RULES` (host tech → classes)

Add the documented alternative vectors. Illustrative (final list in the plan):

```
("react",   ["xss", "prototype-pollution", "rce", "supply-chain"], 0.3),
("next.js", ["ssrf", "prototype-pollution", "rce", "supply-chain"], 0.4),
("angular", ["xss", "prototype-pollution", "supply-chain"], 0.3),
("vue",     ["xss", "prototype-pollution"], 0.3),
# new stacks the KB flags:
("graphql", ["graphql", "idor", "dos"], 0.7),
("*llm/ai endpoint token*", ["prompt-injection", "ssrf", "rce"], 0.5),
```

Confidence stays low for advanced/rare vectors so ranking keeps them below strong
signals — but present, so quota (Spec 3) can give them a slot.

### 5.2 `endpoint_matrix._raw_classes` (endpoint → classes)

Add rules for the missing classes (classic clear signals FIRST, then alternatives):

- **command-like param** (`cmd`, `exec`, `command`, `run`, `ping`, `host`, `ip`,
  `dns`, `code`; new `_CMD_PARAMS` data set) → `rce`/`command-injection` (t1) —
  classic, currently absent.
- **file-upload endpoint** (multipart, `/upload` path, `file`/`avatar`/`attachment`
  params) → `file-upload` (t1) + `rce` (t2) — classic, currently absent.
- **body-accepting (POST/PUT/PATCH/DELETE)** → append `deserialization` (t2) to the
  existing `sqli/nosqli/csrf`.
- **render/template signals** (path or param hinting a template/render/preview) →
  `ssti` (t2).
- **LLM/AI endpoint signals** (`/chat`, `/completion`, `/prompt`, `/ai`, `/agent`,
  `assistant`, `llm`) → `prompt-injection` (t1) + `ssrf` (t2).
- **supply-chain / disclosure paths** (`.git`, `.env`, `package.json`,
  `composer.lock`, `/.well-known/`, CI config paths) → `supply-chain` (t2) +
  `info-disclosure` (t2).
- keep every existing rule (classic scenarios stay).

New param/path token sets live as DATA next to the existing `_FILE_PARAMS` /
`_REDIRECT_PARAMS` / `_REFLECT_PARAMS` sets so adding a class stays a one-line edit.

### 5.3 Always-on baseline — data here, WIRING DEFERRED TO SPEC 3

The catalog function `always_on_leads(host)` (data, Task 1) emits the `always-on`
classes as suspected-shaped leads for every in-scope host, independent of
fingerprint/endpoints.

**Wiring into the worklist is deferred to Spec 3** (discovered during Spec 2
implementation 2026-07-14): appending 4 baseline leads/host contends for the GLOBAL
`max_hunts` budget and per-class analyst computation, and — with no quota yet — caused
real regressions (a cross-host spawned lead starved, analyst run 4×), not just count
changes. Per §9 ("nothing regresses" before Spec 3), the orchestrator wiring lands in
Spec 3, where the breadth quota reserves budget for real leads first. The data
(`always_on_leads`) is shipped and unit-tested in Spec 2; only the `orchestrator.py`
worklist append waits for Spec 3.

## 6. Part 2b — runtime KB feeder (bounded LLM/RAG judgment)

A new module `agent/vector_feeder.py`:

- **Input:** one host's fingerprint + a small sample of its endpoints.
- **Action:** one bounded `rag_search` (the existing MCP/`rag.query`) for
  "documented vuln classes / vectors for `<stack tokens>`", then a single cheap LLM
  call that maps the retrieved evidence to catalog classes NOT already suspected.
- **Output:** ≤K extra suspected-class signals (with the KB ref as `evidence`),
  merged into `sd.state["suspected"]` before worklist build.
- **Budget:** 1 feeder call per host, gated like `consult_budget` — never per
  endpoint. Skipped entirely under `--mock`.
- **Determinism escape hatch:** results are cached per host in state; a replay
  hits cache, keeping runs reproducible.

This is the only new LLM judgment in the spec, and it sits on the margin (proposes
classes the deterministic rules missed), consistent with the design philosophy.

## 7. Units & interfaces

| unit | file | responsibility | deps |
|---|---|---|---|
| catalog data | `agent/vuln_catalog.py` (new) | class → {skill, tier, base_conf} table | none (pure data) |
| tech rules | `agent/personas.py` `TRIAGE_TECH_RULES` | fingerprint → classes (enriched) | catalog |
| endpoint matrix | `agent/endpoint_matrix.py` `_raw_classes` | endpoint → classes (enriched) | catalog |
| always-on seed | `agent/vuln_catalog.py` `always_on_leads(host)` | baseline host leads | catalog |
| runtime feeder | `agent/vector_feeder.py` (new) | KB-grounded extra classes/host | rag, provider (injectable) |
| orchestrator wiring | `agent/orchestrator.py` ~L820-856 | merge always-on + feeder into suspected/worklist | above |

Each unit is independently testable: rule tables are pure functions over a dict;
the feeder takes injectable `rag`/`provider` (fake in tests).

## 8. Testing

- **Rule tables (deterministic):** table-driven unit tests — given fingerprint /
  endpoint fixtures, assert the exact enriched class set (classic still present +
  new alternatives). One test per KB-grounded rule in §3.
- **Always-on:** every in-scope host yields the baseline class set; deduped.
- **Feeder:** `FakeProvider` + fake rag hits → asserts ≤K extra classes with KB
  `evidence`; `--mock` skips it; cache replay returns identical output.
- **Wiring:** an endpoint/fingerprint that previously produced only injection now
  produces the wider set through to the worklist (mock end-to-end, `$0`).
- **No-regression:** existing `endpoint_matrix`/triage tests stay green; skill-filter
  still drops unknown classes.

## 9. Risks & mitigations

- **Vocabulary explosion floods the 25-lead budget** → breadth added here is
  *starved* until Spec 3's quota lands. Mitigation: land Spec 2 behind low
  confidences so nothing regresses; Spec 3 immediately after unlocks it. Acceptable
  because Spec 1's metric will show the wiring is correct even before quota.
- **Feeder cost creep** → hard 1-call-per-host budget + cache + `--mock` skip.
- **False-positive risk from exotic classes** → the 7-Q validate gate is unchanged
  and still owns promote; wider *leads* don't mean wider *confirmed*.

## 10. Reference sources (external corpora — grounding for §5 rules)

Useful references found in sibling projects for the classes amaterasu's rules
under-cover. `recon-skills/redteam/hunt-*` are the richest (dedicated per-class,
`report_count`-backed); `Claude-Red/Skills/web/offensive-*` and `hexstrike-ai`
add exploit primitives. `claude-bug-bounty/skills/web2-vuln-classes` is a single
consolidated file — low added value vs the per-class skills. Paths relative to
`/home/lucas/projects/bug-bounty/`.

| amaterasu class (thin/absent) | best external ref | concrete signals harvested into §5 rules |
|---|---|---|
| deserialization | `recon-skills/redteam/hunt-deserialization` (177L) · `Claude-Red/Skills/web/offensive-deserialization` · hexstrike `DeserializationExploit` | endpoints `/remoting/ /invoker/ /jmx-console/ /wls-wsat/`; header CT `application/x-java-serialized-object`; cookies `rO0=`(Java) `rememberMe`(Shiro) `_VIEWSTATE`(ASP.NET); PHP `O:8:`, pickle `\x80` (header/cookie → fingerprint) |
| file-upload | `recon-skills/redteam/hunt-file-upload` (12 reports) · `Claude-Red/Skills/web/offensive-file-upload` · hexstrike `FileUploadTestingFramework` | endpoints `/upload /avatar /profile-picture /attachment /import`; 10 bypass techniques + magic-bytes table; SVG-XSS, DOCX-XXE, ZIP-slip |
| ssti | `recon-skills/redteam/hunt-ssti` (14 reports) · `Claude-Red/Skills/web/offensive-ssti` | polyglot `{{7*7}}${7*7}#{7*7}<%= 7*7 %>*{7*7}`; engine fingerprint table; triggering contexts = email templates, PDF/report gen, CMS preview, error pages, profile bio (→ reflect params + render paths) |
| prompt-injection (ai-llm-hunting) | `recon-skills/redteam/hunt-llm-ai` (426L, OWASP LLM 2025 + Agentic ASI 2026) | endpoints chat/completion/summariz/agent/RAG; direct+indirect injection payloads; **false-positive gate** (run-twice, OOB-exfil-or-nothing) — feed the validate gate |
| supply-chain | `recon-skills/redteam/hunt-cicd` (18 reports) · `hunt-source-leak` | GitHub Actions pwnrequest, Jenkins `/script` console + CVE-2024-23897, JWT RS256→HS256 confusion; detection `X-Jenkins` header, `/.well-known/jwks.json` |
| security-misconfig (web-vuln-reference) | `recon-skills/redteam/hunt-api-misconfig` (24 reports) · `hunt-cloud-misconfig` | mass assignment `{is_admin:true,role:admin}`; JWT alg=none / kid-traversal / JWK-inject; proto-pollution `__proto__`; HTTP verb tampering |
| info-disclosure (recon-leak-hunting) | `recon-skills/redteam/hunt-source-leak` (31 reports) | artifacts `.js.map swagger.json openapi.json .env .git/ asset-manifest.json build-info .DS_Store`; faux-map guard (SPA serving HTML) |
| react/next tech rule grounding | `recon-skills/redteam/hunt-nextjs` (CVE-2024-34351) | `/_next/image` SSRF, `/_next/data/*.json` IDOR, Server-Actions auth bypass, RSC leak; headers `x-nextjs-*`, `__NEXT_DATA__` |

**Follow-up (separate effort, not this spec):** amaterasu's own SKILL.md bodies for
these classes are thinner than the `recon-skills/redteam/hunt-*` equivalents.
Porting/merging the richer external skill text into amaterasu's skills (then
re-ingesting into RAG) is a distinct task — this spec only fixes *matching rules*,
not skill *content*.

## 11. Explicit non-goals

- No change to selection order / budget / quota (Spec 3).
- No concurrency (Spec 4).
- No new skills authored — this spec only *reaches* existing skills.
- Eval phase-set change is Spec 1, not here.
