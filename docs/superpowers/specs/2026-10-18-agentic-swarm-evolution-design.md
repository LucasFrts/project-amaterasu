# Agentic Swarm Evolution — Design

**Date:** 2026-10-18
**Status:** Draft for approval (brainstorming output; plan not yet written)
**Supersedes/extends:** reasoning overlay (strategist/memory/impact-validation), `HUNT_WAVE_WIDTH` parallel hunts, `vuln_class_breadth` S4 dedicated-per-class hunts, `business_logic_program`.

---

## 1. Intent & Why

amaterasu is already a multi-agent system (phase machine + file blackboard + scope gate +
senior consult + reasoning overlay). This evolution turns it into an **autonomous collaborative
swarm** that:

1. runs **up to 5 parallel operators** per target, each thin-context and specialized;
2. lets **multiple Claude Code terminals attach to the same target** concurrently — contributing,
   not restarting — and message each other;
3. moves **knowledge out of prompt-bloated skills into a thin agent-card + RAG** model so operators
   carry minimal context while knowledge is retained;
4. **enforces** that the right specialist agent handles each surface item (no silent generic fallback);
5. lands the three previously-agreed levers: **(1) Claude-as-senior on demand**, **(2) adversarial
   finding verification**, **(3) free operator intervention from the Claude Code terminal**.

**Why now.** Telemetry from 55 runs (§2) shows the current pipeline misallocates effort:
high-converting classes (xss 38%, business-logic 26%) get the least hunting, while low-converting
high-volume classes (sqli 8%, idor 5.6%, info-disclosure 6%) dogpile and `cap` on `no_progress`.
The pipeline also oscillates (hunt 740 ↔ analyst 644) and over-consults on `blocked` (24/34),
which matches the documented "hunter invents API versions / thinks it is blocked" failure. A
specialized, data-prioritized, parallel swarm with a durable shared workspace addresses all of
these at once — **without** sacrificing amaterasu's cost moat (deterministic code + cheap DeepSeek
operators + bounded Claude escalation).

**The hard constraint that shapes everything:** amaterasu's edge is *deterministic code wherever
possible; LLM only where judgment is unavoidable; bounded budget; no free agent chat*. Every choice
below is subordinate to that. "Agents conversing" is realized as a **mediated, asynchronous,
append-only discovery bus**, never real-time agent-to-agent chat (which the memory record shows
produces oscillation, token burn, and hangs).

---

## 2. Telemetry Anchor (data-driven specialization)

Mined from `targets/**/events.jsonl` (55 `session_start`, 16 targets, ~70k events) on 2026-10-18.
Raw method: aggregate `tool_call`/`tool_run` by tool, `hunt_verdict` by `(vuln_class, outcome)`,
`consult` by reason, `director` reprioritize/drop.

**Toolchain reality (drives persona/toolchain split):**
- **HTTP send/replay is the spine:** burp `send_http1/2/3` ≈ 7,855 + `replay` 2,839 + `shell` 4,934.
  → the pentester operator's core tool is HTTP send/replay, not a scanner.
- **Knowledge retrieval is already core:** `rag_search` 1,869 + `memory recall` 1,502 →
  validates RAG-first skill-slimming (§5).
- **Browser lane is real:** chrome `evaluate_script`/`navigate`/`snapshot`/`network` ≈ 2,000.
- **CVE lane is real:** cve `search/triage/lookup` ≈ 600.
- **Recon arsenal:** `httpx-fp` 968, `nuclei` 964 dominate; then katana/ffuf/gau/gau/leaklens/subfinder.
- **Dead/broken tools (health):** `gowitness` 144/219 fail, `linkfinder` 72/75, `naabu` 4/4,
  `gobuster` 4/4. (Arsenal health gate shipped earlier; these still fail — plan should re-check.)

**Class effort vs conversion (`confirmed / total hunt_verdict`):**

| class | hunts | confirmed | convert % | note |
|---|---:|---:|---:|---|
| xss | 13 | 5 | **38%** | underserved, best ROI |
| business-logic | 19 | 5 | **26%** | underserved |
| account-takeover | 18 | 3 | 17% | |
| auth-bypass | 53 | 8 | 15% | high volume + decent ROI |
| nosqli | 24 | 3 | 12% | |
| sqli | 96 | 8 | 8% | **dogpiled, caps on no_progress (82/96)** |
| csrf | 39 | 3 | 8% | |
| info-disclosure | 84 | 5 | 6% | **dogpiled, caps (71/84)** |
| idor | 72 | 4 | 5.6% | **dogpiled, caps (63/72)** |
| ssrf | 23 | 1 | 4% | |
| rce | 20 | 1 | 5% | |
| request-smuggling | 12 | 2 | — | director thrash (reprio 29 / drop 31) → noise |

**Consult reasons:** `blocked` 24, `strong_candidate` 6, `unknown_surface` 4 → Claude-senior
(lever 1) should prioritize `blocked` (where the transport diagnosis is historically wrong).

**Conclusions for specialization priority:**
- **First-class agentic specialists** (dedicated toolchain + tuned agent-card): the high-ROI and/or
  high-volume intersection → **auth-bypass, idor, xss, business-logic, account-takeover**, plus
  **sqli/info-disclosure** which need *more depth, not more breadth* (so: depth caps, not extra waves).
- **Long-tail classes** (ssrf, rce, csrf, deserialization, request-smuggling, host-header, ssti, …)
  stay **skill-injected on the generic pentester persona**, not dedicated personas — low volume /
  thrash / low ROI do not justify maintenance cost.
- **Rebalance breadth:** stop letting sqli/info-disc/idor dogpile; give xss/business-logic a floor.

---

## 3. Goals / Non-goals / Anti-goals

**Goals**
- Up to 5 concurrent operators per target, each thin-context, specialized by `(surface-item, class, skill)`.
- Multi-terminal collaboration on one target: durable shared workspace, no restart, cross-terminal messaging.
- Decentralized atomic claim/lease over a shared worklist (no central dispatcher bottleneck).
- Thin agent-cards + RAG replace whole-skill prompt injection; knowledge retained in the KB.
- Deterministic **routing enforcement**: class X surface item → X specialist, or an explicit
  "no specialist" bus event; never a silent generic hunt.
- Land levers 1 (Claude-as-senior), 2 (adversarial verify), 3 (terminal intervention on the bus).
- Preserve the cost moat: DeepSeek operators, bounded Claude, no free chat, watchdog/budget intact.

**Non-goals**
- Not replacing the orchestrator/phase-machine with a Claude Code `Workflow` swarm (cost; fights design).
- Not real-time agent-to-agent chat.
- Not a persona per vuln-class (specialization lives in the skill axis, not the persona axis).
- Not continuous/background Claude orchestration of the whole hunt.

**Anti-goals (would make this a failure even if it "works")**
- Re-introducing hunt↔analyst oscillation / token burn / unbounded consults.
- Two terminals corrupting shared state (last-writer-wins on `state.json`).
- An operator running generic when a specialist exists (enforcement bypass).
- Skill-slimming that drops knowledge instead of relocating it to the KB.
- Any Claude layer that escapes the scope gate, ROE prefix, or watchdog.

---

## 4. Roster (reorg + where new personas earn their keep)

Specialization has **two axes**: *persona* (cognitive job + toolchain — expensive to add) and
*vuln-class* (payload/knowledge — cheap, lives in the 66 skills + RAG). **Proliferate the class axis;
keep personas lean (~7).** A running pentester operator is never generic: it is instantiated with
one class skill + one surface item + the triage signal.

| Persona (lane) | Cognitive job | Toolchain | Folds in |
|---|---|---|---|
| **explorer** | breadth map, no exploit | recon arsenal (httpx/nuclei/katana/gau), js-mining, deep-crawl | recon, triage, crawl, js_api_miner |
| **pentester** | confirm one exploitable bug | HTTP send/replay (burp/replay), payloads | hunt + payload-smith; **class specialization via injected skill** |
| **auth_hunt** | authz/replay across identities | replay harness (own/cross/unauth) | auth_hunt, idor-replay, ato (distinct toolchain) |
| **logic_hunt** | business-logic flows | browser-use flows | business-logic program (distinct toolchain) |
| **verifier** | adversarial FP-kill | replay + re-test | validate + **lever 2 adversarial verify** |
| **coordinator** | theory-of-target, route, re-rank, assign nothing (claims are decentralized) | read-only bus + **Claude-on-demand (lever 1)** | strategist + senior |
| **report** | submission-ready writeup | read-only | report |

Support (not lanes): `cve-analyst` (CVE MCP), `policy_gate`/`scope_gate` (governance / White Cell,
unchanged), `explorer` subsumes sector/osint.

Browser capability is shared by `logic_hunt` and the `pentester` when a class needs it (xss),
reached via the chrome MCP (already egress/WebRTC-guarded per memory).

---

## 5. Skill-slimming → thin agent-card + RAG (lever for context extraction)

**Problem (measured):** `skill_injection_audit` found 76% of skills truncated by the 6000-char
head-cut and 52% decorative (never injected). Whole-skill injection is bloat; `rag_search` is
already the most-used knowledge tool (1,869 calls).

**Model (hybrid, per persona):**
1. **Agent-card** — a tight, hand-curated core per persona/class (target budget: a few hundred
   tokens), always-on. The irreducible method + oracle + the 3-5 highest-signal moves. This is the
   "retained knowledge, no bloat".
2. **RAG on demand** — the rest of each skill is chunked into the KB (ChromaDB). The operator pulls
   the relevant class slice at hunt time via `rag_search`, scoped by `(class, tech_sig)`. Nothing
   large sits in the base prompt.
3. **Skills that remain as skills** are rewritten lean (method-first, drop prose/decorative
   sections), sized to the agent-card budget; their long tail moves to RAG.

**Retention guarantee:** slimming is *relocation*, not deletion. A skill's content must exist in
the KB (ingested + retrievable) before its prompt-injected bulk is cut. A reachability test (from
the prior skill-injection work) gates this: every class must return relevant chunks from
`rag_search` post-migration.

---

## 6. Collaboration substrate: shared workspace + decentralized claim + multi-terminal

**Shared workspace = the target dir.** The durable, append-only bus is the source of truth and the
collaboration medium. It survives restart → satisfies "contribute, don't restart".

- **Discovery bus** — append-only `events.jsonl`-style stream, extended with structured
  `discovery` / `claim` / `release` / `message` records. Append-only = safe for N concurrent writers.
- **Worklist** — shared, append-only, each item = `(surface-item, class, skill, priority)`. New
  discoveries append new items (the non-linear "post-exploit → new recon" from real teams).
- **Claim/lease (decentralized)** — an operator atomically claims a worklist item with a **lease +
  TTL** (file-lease / atomic rename, no central dispatcher). If a terminal/operator dies, the lease
  expires and another claims it. This is the Rapid7 "assign a segment" model, boss-free. Prevents
  5 operators + 2 terminals colliding on the same item.
- **`state.json` concurrency** — today it is atomic-write last-writer-wins = unsafe for two
  orchestrators. Decision: **per-subdomain / per-operator state ownership** so concurrent writers
  never target the same file; cross-cutting shared facts live only on the append-only bus, never in
  a single rewritten `state.json`.

**Multi-terminal messaging — two layers:**
- **Durable (source of truth):** `message` records on the bus. A terminal/operator reads them at
  the claim/hunt boundary (same drain point as `directives.jsonl` today). Survives, auditable,
  scope-gated.
- **Live nudge (optional):** `SendMessage` between local Claude Code sessions on the same machine
  (they already see each other via `ListAgents`). A nudge only points at a bus record; the bus
  remains the truth. No shared mutable state travels over the nudge.

**Lever 3 (terminal intervention):** an operator in a Claude Code terminal writes a `directive` /
`message` to the bus (already drained at the hunt boundary, scope-gated). Intervention is "just
another bus event" — no new mechanism, works identically for a human-driven terminal and an
autonomous operator.

---

## 7. Routing enforcement (amaterasu must obey the specialists)

A deterministic **routing gate** (same spirit as `scope_gate`, not LLM judgment):

- Every claimed worklist item carries a `class`. The gate resolves `class → specialist persona +
  required skill + toolchain`.
- If a specialist exists, the operator **must** be instantiated as that specialist with that skill.
  No generic-hunt fallback.
- If no specialist exists for a class, the gate emits an explicit `no_specialist` bus event
  (routed to long-tail generic pentester + skill injection) — a visible decision, never a silent
  downgrade.
- The gate is testable in isolation (fail-closed: unknown class → explicit event, not a guess).

---

## 8. Levers 1 & 2 (wiring into the swarm)

- **Lever 1 — Claude-as-senior on demand.** `provider.py` is already a Protocol; `ClaudeCodeProvider`
  exists. The coordinator's heavy tier optionally routes to **Opus** instead of `DS_PRO` for the
  hardest escalations only — prioritizing `blocked` (24/34 of consults, historically mis-diagnosed).
  Bounded by the existing `consult_budget`. Cheap operators grind; Claude reasons only at the gate.
- **Lever 2 — adversarial verification.** The `verifier` persona fans out one short verify agent per
  candidate finding (bounded by candidate count, usually <10), adversarially re-tests, verdict =
  `isReal && in-scope`. Advises only; the 7-Q / finding gate still owns promote. Directly attacks
  the documented hollow-promotion / N-A / capped-FP problem. One-shot, post-discovery drain.

---

## 9. Constraints (non-negotiable; inherited)

- Scope gate (fail-closed, anchored-suffix) + ROE header prefix + post-PoC scope audit — unchanged,
  apply to every operator and terminal.
- Per-hunt watchdog (MCP 90s / API 120s) + bounded budget + no free chat — every swarm/terminal path
  inherits these. A Claude layer that cannot inherit the watchdog does not ship.
- Egress: host has NO VPN; the egress mesh must be up before any live tooling (operators and
  terminals alike). No live fire without it.
- Cost moat: DeepSeek default operators; Claude only at the bounded senior gate; verify is one-shot.
- Arsenal health gate applies; the broken tools in §2 (gowitness/linkfinder/naabu/gobuster) must be
  re-checked before relied upon.

---

## 10. Sub-specs (build order)

Coherent umbrella; natural slices (model: `business_logic_program`):

- **S0 — Collaboration substrate.** Discovery bus records, append-only worklist, decentralized
  claim/lease + TTL, per-owner `state.json`, multi-terminal messaging (durable + live nudge). This
  is the foundation; everything else rides it.
- **S1 — Roster reorg.** Collapse/relabel the 11 roles into the ~7 personas (§4); keep
  class-specialization in the skill axis. Parallel operators up to 5 off the claim substrate.
- **S2 — Skill-slimming + RAG.** Agent-cards per persona/class; migrate skill bulk to KB;
  reachability test gates each cut (relocation, not deletion).
- **S3 — Routing enforcement gate.** Deterministic `class → specialist` gate, fail-closed,
  `no_specialist` bus event, isolated tests.
- **S4 — Levers.** (1) Claude-as-senior toggle on the coordinator heavy tier (prioritize `blocked`);
  (2) adversarial verifier fan-out; (3) terminal intervention confirmed on the bus drain.
- **S5 — Rebalance (data-driven).** Breadth quotas from §2: floor for xss/business-logic; depth
  caps instead of extra waves for sqli/info-disc/idor; demote thrash classes (request-smuggling).

Each slice: TDD, injectable deps (so `--mock` and tests stay honest), merged behind flags, degrades
to current behavior on any failure path.

---

## 11. What's left to the builder

- Exact on-disk schema/format of the new bus records and worklist (extend `events.jsonl` vs a
  sibling append-only file) — builder's call, constrained by "append-only, N-writer-safe, drained
  at the existing hunt boundary".
- Lease TTL value and claim primitive (atomic rename vs lockfile vs flock) — builder's call.
- Agent-card token budget per persona and the exact per-class card content — builder's call within
  §5; the reachability test is the acceptance bar.
- Where the `class → specialist` table lives (config vs manifest) and its default long-tail mapping.
- Whether multi-terminal live nudges use `SendMessage` as-is or a thin wrapper.
- Plan sequencing and flag names (owned by the plan, superpowers:writing-plans).

---

## 11b. Concurrency primitives (researched 2026-10-18)

Best-practice basis for S0 (same-host multi-terminal only — matches "local Claude sessions on
one machine"):
- **Discovery bus** = append-only JSONL opened `O_APPEND`, **one record per single `write()`**, each
  record kept small (target < 4096 B = PIPE_BUF → no interleaving on a local filesystem, same host).
  Never on NFS/SMB (append is simulated + racy there).
- **Claim** = atomic `os.replace()` rename of a claim file on the **same local filesystem**, carrying
  a **lease + TTL**, a **fencing token** (monotonic counter) so a zombie/paused owner can't commit
  after being superseded, and a **reaper** for expired/orphaned claims. Owner re-checks lease before
  committing a finding.
- Rationale: avoids a DB dependency while giving safe N-writer coordination for the terminal case;
  the intra-run operator case stays in-process (see §11c decisions).

## 11c. Builder-check decisions (locked 2026-10-18; user delegated via goal)

Answers to the builder-check's forking questions, grounded in the current code + §11b research:

- **Process model (Q1):** *Hybrid, staged.* Intra-run, the 5 operators stay **in-process threads**
  (keep the existing `run_wave` ThreadPoolExecutor + deterministic main-thread merge + the "wave
  worker never reads shared state" invariant). The cross-process file-lease/claim + append-only bus
  is **only for separate terminals** (each terminal = one orchestrator process on the shared target
  dir). This keeps S0 additive, not a rewrite, and protects the proven merge path. Full multi-process
  single-run swarm is a deferred future option, explicitly out of scope now.
- **Swarm scope (Q2):** The worklist/claim substrate governs **only the hunt / auth_hunt / logic_hunt
  segment**. `recon / fingerprint / triage / report` stay deterministic and sequential — they
  *produce* the worklist; swarming them would break the "deterministic where possible" moat. The
  `explorer` persona is a relabel of recon/triage, still run as the deterministic phases, not as
  claim-workers.
- **Coordinator (Q3):** = the existing **per-wave, budget-bounded `strategist.direct_wave` call**
  (episodic, not always-on). It does **not** consume an operator slot and does **not** continuously
  rewrite the worklist (that would fight the append-only invariant). The routing gate (§7) runs at
  **dispatch time** (orchestrator hands a claimed lead to an operator), not continuously.
- **Lever 1 provider mixing (Q4): CONFIRMED wiring 2026-10-18.** `complete(..., model=...)` is already
  per-call and `ClaudeCodeProvider` shells `claude -p --model <m>` per call (`provider.py:94-105`), but
  **only one provider instance exists** (`orchestrator.py:2561`) and there is **no per-call provider
  routing** — model ids are DeepSeek-specific strings. Decision: inject an **optional second
  `senior_provider` instance** (built in `_make_provider`, default `None` = current behavior). The
  single, already-isolated senior dispatch at **`orchestrator.py:391-394`** (`run_agent("senior", …,
  model=heavy)`, `heavy` computed at `orchestrator.py:1500`) routes to `senior_provider` + an Opus
  model id when set, else the main provider + `MODEL_HEAVY` (= DS_PRO today). New flags:
  `--senior-provider {none,claude-code}` + `--senior-model`. Prioritize `reason=blocked`.
  Bounded by the existing `ConsultLedger` / `consult_budget` + situation cache (a cache hit spends no
  budget). **Watchdog gap to close:** the senior dispatch runs on the main thread **outside** the
  780s wave-watchdog (`orchestrator.py:377-416`); its only bound today is `run_agent timeout=600`. S4
  must wrap the senior/Opus call in its own bounded wall timeout (per `hunt_no_watchdog_hang`). The
  Strategist heavy-tier consumer (`orchestrator.py:1517-1521`) stays on DS_PRO initially; routing it
  to Opus too is a flag-gated follow-up, not the first cut. NOT `--provider claude-code` for the whole
  run.
- **Terminal safety (Q5, SAFETY-CRITICAL, fail-closed):** a terminal may contribute **data /
  directives / tool-requests to the bus ONLY**. A terminal **never fires its own attack traffic**
  against the target from raw Bash/chrome. Any tool a terminal wants to run is submitted as a
  tool-request on the bus and executed by the orchestrator through the **same scope-gated,
  egress-covered tool runner** the autonomous operators use. A terminal firing raw traffic is out of
  contract. This is how scope gate / ROE / egress are enforced on an independent process.
- **Finding rollup (Q6):** intra-run findings still land via the main-thread merge (threads, per Q1)
  → `Blackboard.rollup()` unchanged. Across terminals, confirmed findings are **append-only bus
  records**; a deterministic rollup reads (per-owner state ∪ bus-confirmed) and **dedups by
  fingerprint** (reuse the `MemoryStore` dedup pattern) at report time. The 7-Q / finding gate still
  owns promote; the verifier drains candidates from the bus. No silent drop/double-count because
  dedup is by fingerprint.
- **Skill RAG prerequisite (Q7): CONFIRMED in code 2026-10-18.** Full skill bodies are **already
  ingested** and heading-aware-chunked (`rag/ingest.py:77-104`, `rag/chunk.py:63-84`; NO 6000 head-cut
  in ingest — the 6000 cap is agent-side inline injection only, `agent/config.py:50`). Chunks carry
  `source=arsenal`, `vc_<class>` booleans, `impact_tier` (`rag/store.py:12-32`, `rag/tag.py`).
  `rag_search` already filters by `source=arsenal` + `impact=<class>` (`rag/query.py:22-37`). So **no
  re-ingest needed** — the KB already retains the knowledge. S2 scope is therefore:
  1. **Build the RAG-retrieval reachability test** (does NOT exist): iterate every class/skill, assert
     `rag_search(source="arsenal", impact=<class>)` returns that skill's chunks. (Today only
     injection-reachability exists — `agent/tests/test_skill_reachability.py` — and a 2-skill RAG
     spot-check.) This test is the migration gate.
  2. **Expose `source="arsenal"` in the MCP tool docstring** (`rag/mcp_server.py:84-87` only advertises
     bbd/watchstack → operators never pull skill chunks via RAG today).
  3. **Tune the snippet cap** — `RAG_SNIPPET_CHARS=160` / `RAG_RESULT_MAX_BYTES=1800`
     (`rag/config.py:47-48`) is too tight to carry actionable method to a thin operator; raise/tune so
     a RAG pull is self-sufficient.
  4. **Author thin agent-cards** per persona/class and cut the inline head-cut injection
     (`load_skill`, `agent/personas.py:130-136`) down to card size, delegating depth to `rag_search`.
  (So S2 is card-authoring + MCP/source exposure + cap tuning + the reachability gate — not a re-ingest.)

## 12. Open decisions carried to the plan

- Same-SHA re-run to split the depth→breadth variance (per `impact_rate_regression_2026_10_17`)
  before trusting S5 rebalance numbers as a regression baseline.
- Whether `logic_hunt` and `pentester` share one browser pool or separate (egress/WebRTC guard
  already exists; contention is the open question).
