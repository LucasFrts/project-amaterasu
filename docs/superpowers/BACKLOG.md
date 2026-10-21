# amaterasu — Consolidated Backlog

> Single source of truth for what is in-flight, open, and trash. Built 2026-10-19
> from a full specs/plans-vs-main audit (86 specs + 107 plans) cross-referenced with
> the 4 live sessions (cf/1c/a7/9c). Most initiatives are SHIPPED — this doc lists
> only what remains, so nobody re-plans finished work or loses in-flight work.

**main tip:** post-landing batch (`dc8b679` eval-oracle 3-way + `ebf8698` xss-gate + doc-lands + CLAUDE.md fix, landed by a7 off `6221d5b`). · **eval baseline (re-graded, truthful):** 19.2% impact, 0 real FP.

---

## 1. In-flight (real work, tracked)

| Item | Owner | State | Next action |
|---|---|---|---|
| `fix/telemetry-p0-adjustments` (`dc8b679`, oracle FP-metric / family-aware is_expected) | 1c | LANDED on main (a7 batch, --no-ff 3-way) | done |
| `fix/xss-gate-no-specialist` (`ebf8698`, freeform vuln_class coerce at exact-key lookups) | cf | LANDED on main (a7 batch) | done |
| Elastic 9.5.5 full-force hunt (operational, NOT a code project) | a7 | DONE | 3 hunts (kibana anon+authed, es authed) + 2 grey-box source audits; 0 confirmed (latest hardened); known-CVE path on 8.17.3 confirmed CVE-2025-25012 open-redirect (not bounty-payable) |
| 2 novel SSRF leads — (A) Kibana Agent Builder plugin-install SSRF, (B) ES\|QL federation HTTP-datasource SSRF | a7 | documented source leads, NOT live-confirmed | both heavily precondition-gated (A: Enterprise-license + experimental-flag + agentBuilder:write; B: federation off-by-default static setting). Live confirm needs an instance rebuild (no data volume) → deferred, disproportionate for low practical sev. Durable in `project_elastic955_ssrf_leads.md` |
| business-logic program: `logic_hunt` phase + BL report | — | PARTIAL (budget + flows shipped) | finish logic_hunt + BL-report phases |

## 2. Open work — real code value (priority order)

1. ~~MCP arsenal session-pool redesign~~ — **FIXED 2026-10-19** (`789b04a`, `_SessionPool` in `agent/deepseek/mcp_bridge.py`). This item was stale (re-discovered as "still open" during the 2026-10-21 agentic-parallelism brainstorm before being re-verified fixed). Re-confirmed on `main`; `feat/cockpit-tui` doesn't have it yet. memory [[project_mcp_session_pool_contention]]
2. **Strix egress iptables seal + strix_bridge loopback de-proxy** — strix runs **direct** (real-IP-capable), safe only because fenced to loopback/eval. Un-gating real targets blocked on this. (`arsenal/strix_bridge.py`, gated at `6623c41`) · memory [[project_strix_egress_ip_leak]]
3. **Ollama VRAM contention root-fix** — local tier OOM-dead in-flow (peer bge-small embedders starve llama-server). Now *mitigated* (circuit-breaker latch `c1b2936` + health probe `efc89e6` + alarm `69fb30e`) so a dead local degrades cleanly to deepseek — but the hybrid local tier still effectively never fires. Needs GPU arbitration / shared embedder across the 4 peers. (`rag/embed.py`) · memory [[project_ollama_inflow_cuda_oom]]
4. **cap-gap close** — capability gaps not closable via `--max-hunts`/directives; only lever is `SPECIALIZED_PER_HOST`. · memory [[project_capgap_close_via_directives]]
5. **DOM-XSS oracle** — (REPLACES the earlier "XSS gate bug" framing, which was a MISDIAGNOSIS: `_is_xss` is correct and no XSS candidate ever reached validate — they die in hunt). Real remaining gap: Juice Shop XSS is DOM/client-rendered, but hunt judgment + `xss_probe` both check only **server-body reflection** → DOM XSS is structurally uncatchable (0/5 in eval). Needs a client-render oracle (chrome rendered-DOM) or dalfox-driven confirmation. · memory [[project_frontend_vision_xss_gap]]
6. **Flow/Map hierarchical clustering** — never started; plan re-surfaced untracked. (`plans/2026-07-02-flow-map-hierarchical-clustering.md`) · memory [[project_phaseB_fastfollows_already_shipped]]
7. **Dashboard storyline/map UI** — `dashboard/` is an `__init__.py` stub despite 3 design docs (06-18, 06-30 ×2). Graph builder exists (`agent/graph.py`) but no served UI.
8. **`no_specialist` drops impact-class leads** — RESOLVED (misdiagnosis: telemetry shows those leads were hunted + confirmed, no drop). Real cause was freeform/editorialized `vuln_class` defeating the exact-key lookups (skill_dir_for / routing_gate / tool_playbook) → FIXED `ebf8698` (coerce at the 3 lookup sites; `normalize_vuln_class` dedup passthrough untouched).
9. **fingerprint → js-catalog consumption** — catalog mined (orchestrator recon-seed) but `fingerprint.py` doesn't read it. Minor. · memory [[project_juiceshop_402_invalid_run]]
10. **Verification backlog** — code merged, live acceptance NOT run: arsenal-health-gate acceptance; endpoint-vuln-matrix Tier-B eval. · memories [[project_arsenal_health_gate_shipped]] [[project_endpoint_vuln_matrix]]

## 2b. 2026-10-21 (late night) — flagged for later, not designed yet

- **Multi-program parallelism** — the MCP tool description used to say "Run ONE apex
  at a time" (now removed, since it contradicted the actual per-apex `runlock.py`
  lock, which already supports different apexes running concurrently in principle).
  But "the lock allows it" ≠ "the architecture handles it well" — we WILL need to run
  against several different bug-bounty programs in parallel soon, and need to check
  whether the pipeline actually holds up under that: known related risk surfaces
  already seen tonight — MCP arsenal session pooling (fixed for width>1 within ONE
  run, [[project_mcp_session_pool_contention]] — unclear if it scales across
  SEPARATE apex runs sharing the same arsenal container), Ollama/local-model GPU
  contention across concurrent sessions (already observed live tonight between
  peer sessions, [[project_ollama_inflow_cuda_oom]]), egress proxy pool sizing
  (`POOL_SIZE` in `arsenal/egress/config.py` — sized for one run's rotation, not
  N concurrent programs), and `state.json`/`swarm_bus` concurrency safety across
  apexes (not just within one apex's wave dispatch). Needs its own
  brainstorm/design pass before committing to "yes, run N programs at once" —
  don't just remove the warning and assume it's fine.
- **Jailbreak / prompt-relaxation technique study** — operator asked to flag a
  study of "phases and prompts for jailbreaking / agent relaxation" for the
  backlog. Noted AS-IS, not yet scoped: the safe, already-adjacent reading is
  jailbreak/prompt-injection as a TARGET vuln class (the repo already has an
  `ai-llm-hunting` skill + prompt-injection coverage for hunting a target's own
  AI/chatbot features) — if that's the intent, this is a natural extension of
  existing hunting capability. A study aimed at loosening amaterasu's OWN
  agent prompts/ROE restrictions is a different, much more sensitive thing and
  was NOT what got built into this request — flag for the operator to disambiguate
  before anyone scopes real work here.

## 3. New capability — needs a design/spec before building (top evolution candidates)

1. **NATIVE GREY-BOX SOURCE HUNTING** (#1 across a7 + 1c). a7's 2 Elastic SSRF leads are invisible to recon/triage/hunt (experimental-flag/opt-in/config-gated surface); only source review found them. amaterasu core is black-box only — a7 bolted grey-box on by hand. Biggest capability gap. · **OWNER: 9c (design, TASK 1, in progress).**
2. **Eval / target strategy bias to latest-version + grey-box.** Known-CVE repro on old versions (e.g. 8.17.3 CVE-2025-25012 open-redirect) is methodology-validation, NOT bounty-payable. Only latest-version 0-day hunting is bounty-relevant → eval + target selection should bias latest + grey-box.
3. **A/B levers still UNMEASURED:** `--thin-skills` (S2) and `--verify` (S4). Baseline is now truthful (19.2% / 0 FP) so they can be measured cleanly.

## 3b. 2026-10-21 brainstorm — 3 parallel design docs (awaiting plan/approval)

Three new design-only docs, no code yet: `2026-10-21-perceive-think-act-loop-design.md`
(shared capture→analyze→decide→act primitive), `2026-10-21-qwen-active-exploration-bots-design.md`
(real-target active-exploration bots, qwen-driven, writes real data), `2026-10-21-agentic-parallelism-design.md`
(pipeline-wide parallelism beyond the hunt-wave MCP fix, which turned out to already be shipped —
see §2 item 1 above). Operator decisions already locked in the mini-bots doc: Ollama circuit-breaker
fallback alternates `deepseek-flash`/`haiku` by default (not pause); bot-created resources are left
in place at session end (no self-delete).

**Gated on live measurement, not decidable from a design session** (do NOT guess these numbers —
ship a conservative default, tune only after real runs produce data):
- Mini-bots timing-jitter curve, wander budget (`N_WANDER`), hammer limit (`K_HAMMER`/`T_HAMMER`),
  stopping-condition thresholds (`M`/`F`) — see the mini-bots doc's own backlog section.
- Loop's stopping condition (max-iterations vs. no-new-information vs. both) — same shape of
  gate, different doc.
- Parallelism pool sizing / per-tool concurrency limits for the 3 newly-named falsely-serial
  gaps (cve_analyst/auth_hunt/strix_exploit host loops, validate drain) — needs wall-clock
  telemetry from a real multi-host run before sizing, not a guess.

## 3c. 2026-10-21 — cross-program layer (Scout + Ledger + Hypothesis) — design in progress

**Owner: bug-bounty-10.** NOT the hunt pipeline — a layer *above* the orchestrator,
operating across programs/apexes, picked up because every apex under `targets/`
either stalls mid-phase for months (snapchat: 14/396 hosts, halted 4mo) or reaches
`report` with real confirmed findings that never get tracked to submission. Pinged
amaterasu-98 for conflict check against today's 3 brainstorm docs (perceive-think-act /
qwen-bots / agentic-parallelism) before writing the spec.

- **`amaterasu/ledger/`** — per-program+class finding status (candidate→confirmed→
  submitted→paid/rejected); stops a confirmed finding from rotting on disk unsubmitted.
- **`amaterasu/scout/`** — ranks HackerOne programs (bounty $ × under-scanned signal)
  via the already-wired `hackerone` MCP (`get_program_stats`/`search_disclosed_reports`),
  standalone v1 command, manual review before launching a run.
- **Hypothesis layer** — two new pre-run agents (broad: scope/history → where to focus;
  specific: stack/fingerprint + RAG/CVE → which class) that seed the orchestrator's
  `--phases`/hint before `state.json` exists. Deliberately pre-run, not inside the hunt
  loop, to stay disjoint from `strategist.py` (mid-hunt) and the grey-box backlog item.

Design doc: `docs/superpowers/specs/2026-10-21-scout-ledger-hypothesis-design.md` (next).

## 3d. 2026-10-21 — architectural deepening backlog (orchestrator/dashboard/tui/battery/mcp scan)

**Owner: this session.** Companion scan to the fingerprint-module deepening already
in flight elsewhere (8 parsers / state.json lock, Opus plans → Haiku implements →
Opus reviews). Scope: `agent/orchestrator.py`, `agent/strategist.py`, `dashboard/`,
`agent/tui/`, `agent/battery/`, `agent/mcp/*` (excludes blackboard/fingerprint/CVE
pipeline). `agent/battery/` and `agent/mcp/` came back clean — deliberately
well-factored, no candidates forced. Report: `/tmp/architecture-review-20261021-185826.html`
(ephemeral, not in repo).

Working this top-down, same pattern as fingerprint: Opus plans → Haiku implements →
Opus reviews, Strong candidates first.

1. **Strong — collapse `run()` into named phases.** `agent/orchestrator.py:1111-2704`
   (1593-line phase machine, 11 phases inline, 30+ kwargs). Extract `_phase_<name>(ctx, …)`
   per phase; `run()` becomes a thin sequencer. Do first — foundational, #2 lives inside it.
2. **Strong — give `_process_hunt_result` an honest interface.** `agent/orchestrator.py:2060-2253`,
   closure nested in `run()`'s per-host loop; small declared signature but closes over
   ~20 names invisibly (false-deep). Turn into a `HuntLeadProcessor`-shaped object with
   named deps. Depends on #1 landing first (same function body).
3. **Strong — one shared event-label module across the dashboard seam.** Event-type→
   display-label logic duplicated 4x: `agent/graph.py:6-24` (`_label`, Python,
   authoritative) vs `dashboard/frontend/src/components/nodes/NodeCard.jsx:17-34`,
   `Timeline.jsx:78-95`, `explain.js:51-88` (3 independent JS copies, only a comment
   enforces parity, no test checks it). Consolidate the 3 JS copies into one
   `eventDisplay.js` module. Independent of #1/#2 — can run in parallel.
4. **Worth exploring — share the events.jsonl tailing algorithm.** `dashboard/backend/main.py:107-145`
   (`stream_events`, inline seek+tail) duplicates `agent/tui/datasource.py:18-54`
   (`read_new_lines`, already pure + tested) — docstring admits the duplication.
   Extract into a shared `agent/eventlog.py`.
5. **Speculative — leave `Strategist.consult()` alone.** `agent/strategist.py:255-266`
   is a one-line delegation, one caller shape — a hypothetical seam (1 adapter), not
   a real one. Revisit only if a second distinct wrap-shape caller appears.

## Decisions

- **STRIX** — diagnosed: 0 eval gain BY DESIGN (strix findings flow to `add_hypothesis` only, never validated/reported) and it can't reach a loopback target (no de-proxy). Verdict: keep strix opt-in, real-target only — NOT for eval. For strix to ever count toward eval impact, promote its findings into the re-hunt worklist (`strix_integration.py`).

## 4. Hygiene / cleanup (low effort, do soon)

- **Trash branches DELETED** (1c verified superseded, zero loss): `worktree-arsenal-health-gate` (131 behind), `feat/flow-recorder-spec` (superseded by business-logic program), `fix/phase-extraction-part1` (241 behind). Done.
- **3 untracked specs** — being committed in a7's landing batch (this commit): `hunt-token-economy`, `phaseB-fastfollows` + the plans. (`claude-tiering-strix-activation` + `impact-depth` already on main via cf's merges.)
- **Stale docs fixed in this batch:** CLAUDE.md "known dead capability" race-primitive note corrected — `burst/cross_burst` ARE wired into auth_hunt (`197e6fe`, `orchestrator.py:2544`).
- **`new-program.sh` footgun** (usage/doc, not a code bug): writes `DEST=$ROOT_DIR/$PROGRAM`, so running it with cwd=amaterasu drops stray scope-folders at the repo root. 1c moved the 4 strays to scratchpad. Document the intended cwd.
- **Dirty primary checkout** (`/home/lucas/.../amaterasu` on `fix/cve-analyst-health-false-alarm`): 8 modified `arsenal/skills/*/SKILL.md` + untracked `chaturbate.com/` + flow-map plan. Owner ambiguous (cve-analyst session ended, or pre-existing). Resolve before it's lost or wrongly committed.

## 5. Capacity

- **cf**: tiering + hybrid-default/breaker shipped + merged; freeform-class fix (`ebf8698`) done; else idle.
- **1c**: main-sweep + telemetry P0 done (session closed; handed final landing to a7).
- **a7**: Elastic hunt done; executing the main-landing batch (this commit).
- **9c**: owner of grey-box source-hunting design (TASK 1) + MCP session-pool redesign (TASK 2).

---
*Maintenance: when you finish a backlog item, move it out (git history is the record). When you start one, put your session name in Owner so two sessions don't collide.*
