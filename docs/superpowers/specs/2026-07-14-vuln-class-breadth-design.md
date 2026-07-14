# Design — Vuln-Class Breadth & Hunt Throughput

**Date:** 2026-07-14
**Status:** Approved for planning
**Scope:** amaterasu hunt pipeline — widen the vuln-class attack surface (KB-grounded)
and cut hunt wall-time.

---

## 1. Problem

Two Juice Shop eval runs (baseline + sha `63f373a`) both plateau at **impact-rate
13% (7/52 exploited)**. The second run halved cost ($1.98 → $0.99) and trimmed
wall-time (5668s → 4557s) via phantom-lead fixes, but **coverage did not move**.

Root-cause analysis (not a depth problem — a breadth problem):

1. **The hunt attacks 2 classes out of 6 suspected.** Of `sql-injection, xss,
   file-upload, idor, auth-bypass, prototype-pollution` flagged suspected, only
   `sqli` + `auth-bypass` produced candidates. `xss / idor / file-upload /
   prototype-pollution` were flagged but never meaningfully attacked → 0 candidates.
   Whole classes sit at zero: xss 0/5, xxe 0/1, broken-auth 0/4, misc 0/6.

2. **Three width caps in `config.py` throttle breadth**, not token budget:
   - `MATRIX_CLASSES_PER_ENDPOINT = 3` — each endpoint hunts only its top-3 classes.
   - `SPECIALIZED_PER_HOST = 3` — host suspected classes → only top-3 seeded.
   - `HUNT_SURFACE_BUDGET_CAP = 25` — a rich single host clamps to 25 leads total.
   210 endpoints × up-to-3 classes = 600+ combos ranked best-first into 25 slots;
   tier-1 (injection/auth) fills every slot, tier-2 (xss/idor) never enters.

3. **The class *vocabulary* is a narrow hardcoded subset of the skill catalog.**
   Two deterministic rule tables gate which classes can ever become leads:
   - `agent/personas.py:113` `TRIAGE_TECH_RULES` — fingerprint → suspected classes.
   - `agent/endpoint_matrix.py:81` `_raw_classes` — path/param/method → classes.
   Between them they emit ~12 classes. The workspace has **67 skills + 619
   writeups + 713 CVEs**. Classes like **RCE-via-deserialization, supply-chain,
   prompt-injection, security-misconfig, sensitive-disclosure are never generated
   as leads** — even with infinite budget.

4. **The rules are naive, not grounded.** Example: `react → [xss,
   prototype-pollution]` (conf 0.3). The KB documents React RCE with **no cmd
   param and no upload** (*React2Shell, CVE-2025-55182* — RCE via deserialization).
   Real alternative vectors exist per class (SSRF→RCE, SSTI→RCE, prototype-pollution
   →RCE, Text2SQL prompt-injection→RCE) and are absent from the matching rules.

5. **The eval cannot even see the hunt's real work.** `eval/run_eval.py:115`
   hardcodes `--phases recon,fingerprint,triage,hunt` — **no `validate`**. All hunt
   candidates stay `verdict:None`, `confirmed=[]`. The 7 credited exploits come
   from Juice Shop's own `solved` flags (probe side-effects), not pipeline
   confirmation. A genuine SQLi auth-bypass PoC (admin JWT + differential proof)
   sat unpromoted in `candidates`.

6. **Hunting is slow and sequential.** `run_agent` (`agent/dispatch.py:56`) is a
   blocking provider call; the hunt loop pops one lead at a time. ~76min/run on a
   single host. It is I/O-bound → parallelizable.

7. **Most skill content never reaches the agent** (injection audit 2026-07-14).
   Only hunt/auth_hunt (via a `vuln_class`→`skill_dir_for` match) + 4 fixed-role
   skills inject a skill; a class with no emitting rule → its skill is dead.
   Result: **35/67 skills (52%) are decorative** (never injected unless the agent
   proactively `rag_search`es them). And `load_skill` returns only the
   frontmatter-stripped **head[:6000]** (`SKILL_BUDGET_CHARS`), so **51/67 skills
   (76%) are truncated** — the depth (payloads, chains, validation gates, which
   live *after* the intro) is cut. web-vuln-reference loses 92%, rce-injection 80%,
   xss-hunting 79%. Enriching skill *content* is wasted until injection is fixed.
   (Some decorative skills are legitimately rag-only references — methodology,
   google-dorks, sector-intel, platform-knowledge, evidence-hygiene,
   scope-management — so the fix is to categorize, not force-inject all 67.)

## 2. Goal

Make the agent attempt a **broad, KB-grounded gamut of vulnerability classes**
across the surface — classic scenarios **plus** documented real-world alternative
vectors — while cutting wall-time and keeping the deterministic-first philosophy.

Not every class applies to every target. Some are **always-on** (tested almost
everywhere), some are **conditional** on a deterministic scenario rule, and some
are **proposed at runtime** by grounding the target's scenario against the KB.

## 3. Decomposition — five specs

Each is an independently-shippable unit with its own tests.

**Key architectural thread — the dedicated per-vuln agent.** By the end of the
roadmap the hunt runs as **dedicated agents, one focused on a single vuln-class**
(Spec 4 makes "focus" = vuln-class → a dedicated per-class hunter). This resolves
the skill-injection problem *by design*: a dedicated agent carries exactly **one**
relevant skill, so that skill can be injected **in full** (or richly section-aware)
without competing for prompt budget with other skills. The truncation problem only
exists because today one generic hunt prompt tries to be all classes at once. So
the fix is not "cram many skills" — it is "spawn a dedicated agent per class and
give it its one skill, complete." Spec 4 (dedicated agents) and Spec 5 (correct
per-agent skill context) are wired together for this.

### Spec 1 — Eval measures the hunt *(small; unblocks the metric)*
Add `validate` to the eval phase-set so hunt candidates are promoted/scored. Today
breadth is invisible on the scorecard. Cheap, high-leverage measurement fix.

### Spec 2 — KB-grounded vuln-class matching *(the core)*
Widen the class vocabulary and make the matching rules reflect real documented
vectors. Two parts:
- **2a — enrich the deterministic rules** (`TRIAGE_TECH_RULES` + `endpoint_matrix`)
  with classic + advanced alternative vectors mined from the KB, plus an
  **always-on** host-level baseline class set. Deterministic, versioned.
- **2b — runtime feeding**: per-target scenario → bounded `rag_search` → propose
  extra classes the static rules miss, grounded in the KB at run time.

Detailed spec: `2026-07-14-spec2-kb-grounded-matching-design.md`.

### Spec 3 — Breadth-quota selection
Round-robin the worklist by class (each applicable class gets ≥1 lead before any
class deepens) + raise the width caps in a calibrated way. Kills the injection/auth
dogpile so the wider vocabulary from Spec 2 actually gets hunted.
**Also lands the always-on baseline wiring** deferred out of Spec 2: appending
baseline leads only regresses hunting without a quota (proven in Spec 2 impl — a
spawned lead was starved, analyst ran 4×), so `always_on_leads` gets wired into the
worklist here, budget-reserved behind real leads.

### Spec 4 — Parallel dedicated hunts (focus = vuln-class)
Partition leads into N concurrent workers, each a **dedicated agent focused on one
vuln-class** (the unit of "focus"). `run_agent` is I/O-bound → real concurrency.
Per-host state writes serialized by a lock; candidates merged at validate. Because
each worker is single-class, it is the natural carrier for one full skill (Spec 5).

### Spec 5 — Skill & signal enrichment + correct injection
Make the skills genuinely reach the agent, and be worth reaching. Three pillars:
- **5-inject — fix the injection pipeline.** Leverage the dedicated per-class agent
  (Spec 4): inject its single matching skill in full / richly section-aware (not a
  6000-char head-cut). Categorize skills as `{auto-inject-by-class, rag-reference}`;
  add a reachability test asserting every auto-inject skill is emittable by ≥1 rule
  (kills the 52%-decorative gap for orphan classes: race, websocket, ldap,
  parameter-pollution, subdomain-takeover, ato, cors).
- **5-content — enrich thin skills** from the sibling corpus `recon-skills/redteam`
  (Tier 1: request-smuggling 90→520L, wordpress, race, ato, mfa, ssti, cors, grpc,
  supabase, firebase; Tier 2 cherry-pick modern/report-backed vectors into xss/rce/
  idor). Then re-ingest into RAG.
- **5-harvest — structural harvest.** The `Attack Surface Signals` sections (59
  recon-skills + 30 amaterasu skills) feed the deterministic matching rules
  (Spec 2); the `Gate 0 / OOB-or-it-didn't-happen` sections feed the 7-Q validate
  gate; the `Chains & Compositions` sections feed the Strategist/senior consult.

Reference mapping: see `project_external_ref_skills_for_breadth` memory + Spec 2 §10.

## 4. Order & dependencies

`Spec 1 → Spec 2 → Spec 3 → Spec 4 → Spec 5`

- Spec 1 first gives an honest metric to judge every later change against.
- Spec 2 is the substance (wider, grounded vocabulary).
- Spec 3 immediately after unlocks that vocabulary — without the quota, Spec 2's
  wider class set is starved by the 25-lead best-first budget, so the coverage
  gain is invisible until Spec 3 lands. Pairing 2+3 shows the real coverage jump.
- Spec 4 buys the wall-time headroom the now-wider, now-unstarved surface consumes
  — and its dedicated per-class agents are the vehicle Spec 5 injects into.
- Spec 5 last: with dedicated agents in place (Spec 4), one full skill per agent is
  cheap, so enriching + correctly injecting skills pays off instead of being
  truncated. 5-harvest also feeds back into Spec 2's rules (iterative).

(User directives: author the **detailed** spec starting at Spec 2; sequence Spec 3
immediately after Spec 2; **author Spec 5's detailed spec next** — including the
skill-injection audit/fix — even though it executes late, because its findings
reshape the earlier specs' wiring.)

## 5. Design philosophy constraints

- **Deterministic-first.** The class catalog + applicability rules are DATA and
  code. The only LLM judgment is 2b's bounded per-host vector proposal.
- **Grounded, not guessed.** Rule enrichment cites KB evidence (writeup / CVE).
- **Injectable deps.** Everything stays `--mock`-able and unit-tested.
- **Fail-closed safety unchanged.** Scope gate, ROE, post-PoC audit untouched.

## 6. Success criteria

- Eval scorecard credits hunt-confirmed findings (Spec 1).
- Suspected→candidate coverage rises from 2/6 classes toward all applicable
  classes; ≥1 previously-zero class (xss / idor / xxe) produces a candidate.
- Class vocabulary reachable as leads expands from ~12 to the full skill catalog.
- Wall-time per run drops materially via parallel foci (Spec 4).
- **Every auto-inject skill reaches its dedicated agent in full** — 0 decorative
  auto-inject skills (reachability test green), no silent head-truncation of the
  matching skill (Spec 5).
- Thin skills (request-smuggling, wordpress, ato, race, mfa, ...) reach parity with
  the `recon-skills/redteam` references; re-ingested into RAG (Spec 5).
- No regression in false-positives (stays 0) or scope safety.
