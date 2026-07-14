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

## 2. Goal

Make the agent attempt a **broad, KB-grounded gamut of vulnerability classes**
across the surface — classic scenarios **plus** documented real-world alternative
vectors — while cutting wall-time and keeping the deterministic-first philosophy.

Not every class applies to every target. Some are **always-on** (tested almost
everywhere), some are **conditional** on a deterministic scenario rule, and some
are **proposed at runtime** by grounding the target's scenario against the KB.

## 3. Decomposition — four specs

Each is an independently-shippable unit with its own tests.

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

### Spec 4 — Parallel hunts by distinct focus
Partition leads into N concurrent workers by focus (e.g. injection /
access-control / recon-disclosure). `run_agent` is I/O-bound → real concurrency.
Per-host state writes serialized by a lock; candidates merged at validate.

## 4. Order & dependencies

`Spec 1 → Spec 2 → Spec 3 → Spec 4`

- Spec 1 first gives an honest metric to judge every later change against.
- Spec 2 is the substance (wider, grounded vocabulary).
- Spec 3 immediately after unlocks that vocabulary — without the quota, Spec 2's
  wider class set is starved by the 25-lead best-first budget, so the coverage
  gain is invisible until Spec 3 lands. Pairing 2+3 shows the real coverage jump.
- Spec 4 buys the wall-time headroom the now-wider, now-unstarved surface consumes.

(User directives: author the **detailed** spec starting at Spec 2; sequence Spec 3
immediately after Spec 2.)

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
- No regression in false-positives (stays 0) or scope safety.
