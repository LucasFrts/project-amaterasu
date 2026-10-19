# Impact-Depth Evolution — Design

Status: Draft for approval (brainstorming output; plan not yet written)
Date: 2026-10-19
Author: amaterasu-cf (coordinated with amaterasu-1c / -db / -28 / -e5 / -5d)

## Why / intent

A hunt-tool-improvement pass driven by a Dr.-Emre-style brief (autonomous
"methodology not script" hacker, auto-exploit of vulnerable services, token
discipline, graceful tool-failure fallback, write-up-assisted unblocking, and a
check that the local Ollama tier actually works in our flows).

Investigation of the 2026-10-17 JuiceShop eval + live telemetry + the code +
the five parallel terminals **reframed** that brief:

- **Several of the brief's asks are already done**: methodology-framed hunt
  prompt (`agent/roles/hunt.md` + skill `methodology-mindset`), `jwt_tool`
  wired end-to-end, and nmap already constrained (`-sV` only after naabu finds a
  non-web port, no `-O`, `-T5`/`--min-rate` banned). These are out of scope.
- **The real score ceiling is depth/conversion, not discovery.** The eval
  seeded **120 leads and hunted 100% of them** (`session_end unhunted:0`) yet
  landed 15% impact / 16 false-positives. XSS 0/5, broken-access-control 0/9.
  Surface is found; converting it to confirmed exploit is the gap — and that gap
  is already owned by in-flight work (swarm routing+verifier on
  `feat/agentic-swarm-evolution`; the deterministic exploit-battery on
  `worktree-feat-exploit-battery`; token-economy, already merged to main).
- **The "surface never discovered / js_api_miner SKIPPED" signal was a
  telemetry lie** — the producers mine the SPA surface but log under the `crawl`
  name, so the health report mis-reports them as never-run.
- **Ollama is in the flow but OOM-dead and the failure is invisible** — an
  isolated in-flow probe returned HTTP 500 on every local call
  (`llama-server ... CUDA error: out of memory`; GPU 33 MiB free, peer embedders
  hold 5.7/6 GB). `HybridProvider` silently falls back to DeepSeek, so a normal
  run cannot tell a live local tier from a dead one.

So this design owns the **genuinely-open, low-collision** slivers that do not
duplicate the in-flight depth work, plus the local-tier correctness the brief
explicitly asked for. Four independent workstreams (B, A′, C, D), chosen by the
operator on 2026-10-19.

## Evidence base (so a builder need not re-derive it)

- Eval scorecard sha `726aeed`: impact 15% (8/52), FP 16, $3.17, 16 M input tok,
  85 min. `eval/results/2026-10-17-juice-shop*.{json,md}`.
- Telemetry `targets/localhost/localhost/events.jsonl`: `crawl/seed_surface
  leads:120`, `hunt_verdict` 64, `finding` 48, `impact_check` 10,
  `session_end unhunted:0`.
- Live ollama probe (2026-10-19): `OllamaProvider`/`HybridProvider` →
  HTTP 500; `curl /api/chat` → CUDA OOM; `nvidia-smi` 5707/6144 MiB used.
- Root-cause of the "SKIPPED" producers: own-name subsystem telemetry is emitted
  only from the static-fingerprint branch (`orchestrator.py:1039` `if _fp_eps:`,
  `:1055` `if maps:`), empty for SPAs; the functional mining logs as `crawl`
  (`orchestrator.py:935`, via `_js_catalog_seed_surface` `:3083-3122`).
  `eval/health_report.py:134-135,139-140` mirror the same narrow predicate.

## Parity constraints (shared across all four workstreams)

The five terminals agreed a de-confliction contract (recorded here so a builder
honors it). Contested **hot files** and who owns them:

- `agent/config.py:53` **PHASES list** — `db` inserts a `battery` token here.
  **Do not reorder PHASES or add a token without pinging `db` to sequence it.**
- `agent/orchestrator.py` hunt prepare/dispatch region (`~1483` bus-drain,
  `~2015` no_specialist) and `_run_consult` call sites (`~1740/1829`) — `1c`
  (swarm) owns these. **Do not change the `_run_consult` signature; ping `1c`
  before any hook there.** `28` owns the lead-prep reachability probe/clustering
  (`~1893-1950`), already merged.
- `_make_provider` call site — `1c` adds a 2nd (senior) provider construction
  there. **Keep provider changes inside `ollama_provider.py`/`config.py`, away
  from the call site.**
- `agent/provider.py` `DEFAULT_ALLOWED` + `agent/mcp/arsenal_mcp_server.py`
  `EXPOSED` — `e5`, committed at `a0d99c9`. Appending a new read-only tool is
  safe; vet its `avoid_when`/`what_for` in `tools.yaml` for
  writes/state-change/flood/DoS before marking it default-exposed.
- `agent/endpoint_matrix.py` exports (`endpoint_vuln_classes`, `url_to_endpoint`,
  `_REFLECT/_REDIRECT/_FILE/_CMD_PARAMS`, `_DISCLOSURE_PATHS`) — `db` imports
  them read-only. **Preserve them.**

**Sequencing:** `1c` is advancing `main` to the merged swarm branch and will
ping when done; `db` merges the battery when green. Workstreams that touch the
orchestrator hunt region or depend on the battery wait for those merges;
workstreams that don't start immediately. All new findings still stage through
the existing 7-Question gate — nothing auto-confirms.

---

## Workstream B — Local-tier (Ollama) health & correctness

**Intent (clarified by operator 2026-10-19).** Ollama is meant to be the **cheap-
tier workhorse that runs IN normal flows** on low-reasoning / mechanical steps,
to offload the powerful paid models (DeepSeek/Claude) on work that doesn't need
their judgment. Today it fails that intent on three counts: it is **off by
default** (default provider is DeepSeek, so local never runs in a normal hunt),
it is **OOM-dead** (can't load under multi-session GPU contention), and its
**failure is silent** (hybrid falls back to DeepSeek with no signal). The
routing shape is already correct — `HybridProvider` sends only `MODEL_CHEAP`
(triage, report, low-confidence hunt) to local and keeps judgment tiers
(`MODEL_MID/HEAVY`: cve_analyst, hunt-on-lead, validate, consult) on DeepSeek.
This workstream makes the intent real: turn local on, make it loadable, widen the
mechanical work it carries, and make its health visible. Answers the brief's
"verify ollama runs correctly in our flows; fix if wrong; check it's not in
stages it shouldn't be and is where it should be."

**Goals.**
1. A committed, isolated **in-flow health test** that constructs the real
   providers and does a tiny completion, reporting local-serve-OK or the exact
   failure (not a mock). Reusable as a preflight/diagnostic. **It is env-gated /
   skip-when-no-local-endpoint** (settled from review): green everywhere, running
   for real only where Ollama is reachable — a diagnostic, never a gating test
   that would red the suite on CI or any GPU-less box.
2. **Surface the silent fallback as a run-level signal.** `HybridProvider`
   already counts `provider_hybrid served=…` (`ollama_provider.py:_record`); add
   a loud, run-visible health signal when the local-served ratio is 0 under a
   hybrid/ollama run (e.g. a `session_end`/preflight warning + a telemetry
   `provider_health` event) so a dead local tier is never invisible.
3. **Hybrid as the default provider** (operator decision). Flip the default so
   cheap steps try local first in a normal run; keep `--provider` override and
   keep judgment tiers on DeepSeek. Without this the economy never happens.
4. **Shared single embedder instance** (operator decision — the VRAM fix). Today
   each of the ~5 sessions loads its own resident `bge-small` CUDA embedder
   (~1.5 GB each → 5.7/6 GB used, 33 MiB free), so ollama can't load even the 2B
   model. Replace per-session resident embedders with **one shared embedder
   service** all sessions call, freeing GPU for the local model while keeping
   embeddings fast (vs the CPU-embedder alternative the operator rejected). This
   is **cross-terminal infra** in `rag/` + process lifecycle — the biggest
   coordination item here; it changes every session's GPU behavior, so it is
   sequenced and agreed with all five terminals before landing (candidate for its
   own infra sub-plan).
5. **Expand local to mechanical micro-steps** (operator decision). Beyond the
   three current cheap phases, route additional no-judgment micro-calls to local —
   e.g. summarizing tool output, dedup/canonicalization labels, lead
   canonicalization — via the `MODEL_CHEAP`/local path. Requires identifying
   those call sites and routing them; **audit that local carries only mechanical
   work and never a judgment step** (hunt-on-lead / validate / consult stay
   DeepSeek). This is the "is it where it should be / not where it shouldn't be"
   half of the brief.
6. **Loud fallback visibility.** `HybridProvider` already counts
   `provider_hybrid served=…` (`ollama_provider.py:_record`); add a run-visible
   health signal (a `session_end`/preflight warning + a `provider_health`
   telemetry event) when the local-served ratio drops to 0, so a dead local tier
   silently billing DeepSeek is never invisible.
7. **OllamaProvider per-phase model**: it ignores the phase policy model and
   always uses `OLLAMA_MODEL` (`orchestrator.py:1270-1278`); config has exactly
   **one** local model (`qwen3.5:2b`). Builder default (settled from review):
   implement the **explicit-single-model** branch — log once that full-local is
   intentionally single-model, not a silent swallow. A phase→local-model map
   (needing a 2nd, larger local model for MID/HEAVY) is out of scope unless a
   later operator decision adds that model.

**Non-goals / anti-goals.** Not rewriting `_make_provider` or the senior-provider
routing (swarm owns — the hybrid-default flip must not collide with it; coordinate
the default-selection change with `1c`). **Anti-goals:** (a) any "fix" that keeps
routing to DeepSeek while hiding local death — visibility is the point; (b) local
creeping into a judgment step (hunt-on-lead/validate/consult) — those stay on the
powerful model.

**Constraints.** Provider/routing changes stay inside `agent/ollama_provider.py`
+ `agent/config.py`; the micro-step routing touches the call sites it moves, not
the judgment path. The **shared embedder** is `rag/` + infra shared by all five
sessions — agree it with every terminal before landing; never kill peer GPU
processes mid-work. Emit the provider-health event via the existing event log.

**Collision.** Low on the provider files themselves, **but high on two shared
surfaces**: the hybrid-default flip touches provider selection (coordinate with
`1c`'s senior-provider work) and the shared-embedder is cross-terminal GPU infra
(coordinate with all). The committed test + fallback-visibility + per-phase fix
can start immediately; hybrid-default + shared-embedder land only after the
cross-terminal agreement.

---

## Workstream A′ — Telemetry-truth for surface producers

**Intent.** Stop the health report from reporting SPA discovery as "SKIPPED —
the run never reached it" when `js_api_miner`/`endpoint_matrix` actually mined
the surface (logged under `crawl`). The false signal caused a real misdiagnosis
this session and is recorded as wrong in memory.

**Goals.** Make the producers' telemetry honest, by the smaller of:
- emitting own-name `subsystem("js_api_miner"/"endpoint_matrix", …)` where they
  actually do work for an SPA — the pre-run catalog path `_js_catalog_seed_surface`
  (`orchestrator.py:3083-3122`) and the seed/crawl surface classifier that calls
  `endpoint_vuln_classes`; **or**
- broadening the `requires_event` predicates in
  `eval/health_report.py:134-135,139-140` to also accept the seed/crawl surface
  event, so a bundle-mined SPA run isn't graded "never reached".

Prefer emitting own-name telemetry (more honest end-to-end) unless planning finds
it entangles the hunt region (then do the health-report-only fix).

**Non-goals.** Not touching `config.PHASES`; not changing discovery behavior (it
works). **Constraint:** preserve `endpoint_matrix` exports (`db` read-only
import). **Collision:** none on the producer modules; `js_api_miner` untouched by
all peers; keep edits out of `1c`'s hunt region (`~1483/~2015`). Low risk; can
start immediately, same file as others so land after the swarm merge if it needs
the orchestrator body.

---

## Workstream C — Write-up injection on repeated failure

**Intent.** The brief's "when autonomous hunting fails repeatedly, transition to
write-up-assisted" — feed a structured methodology from the RAG when a lead
stalls, instead of only the agent-declared reactive senior consult.

**Goals.**
1. Trigger on a **per-lead lap-failure tally** at the existing lap loop in
   `_hunt_one_lead` (`orchestrator.py:831`, laps already produce a verdict per
   lead). This is lead-scoped and is **distinct from** the global empty-reply
   spin counter `_next_no_progress`/`NO_PROGRESS_CAP` (`orchestrator.py:510`),
   which resets on *any* produced reply and so cannot tell that one lead/class
   repeatedly failed — the earlier draft conflated the two (settled from review).
   Reuse the existing lap structure; do not add a competing global stall counter.
2. On N failed laps for a lead/class, pull a **class-matched write-up** via
   `rag_search(source="arsenal", impact=<class>)` routed through the merged
   token-economy **#3 fit-to-cap assembler** (keeps RAG under
   `TOOL_OBS_CAP_BYTES`), and inject it into the next hunt body **through the
   existing `briefing` seam** (`_hunt_body(..., briefing=…)` at
   `orchestrator.py:113/169`, or the `_hunt_body_with_advice` advice wrapper at
   `:360`) as a `METHODOLOGY` block — content into an existing param, **not** a
   new `_run_consult` hook (settled from review: the seam already exists, so C
   needs no signature change and only minimal contact with `1c`'s region).

**Non-goals / anti-goals.** Not changing the `_run_consult` signature or its call
sites (`1c` owns — ping first if a hook is unavoidable). Not bypassing fit-to-cap
(re-introduces the "47/48 RAG calls truncated" regression #3 exists to fix).

**Constraints.** `agent/consult.py` (uncontested) + the hunt role prompt only.
**Dependency:** `rag_search(source="arsenal")` exposure is a swarm **S2 (Q7.2)**
item — coordinate with `1c`, or gate the pull behind a capability check until it
lands. **Collision:** partial (stall machinery + rag arsenal source); build the
`consult.py` counter now, wire the rag pull after the swarm merge.

---

## Workstream D — `service_exploit` sniper (Redis / WebLogic) as a battery contribution

**Intent.** The brief's headline differentiator — a Sniper-style module that
fingerprints a vulnerable **service** (Redis, WebLogic) and auto-proves
service-level RCE, faster than manual. amaterasu today stops at non-destructive
`msf-check`; there is no autonomous service-RCE proof.

**Decision: contribute to `db`'s deterministic exploit-battery, do not build a
new engine.** The battery already centralizes exactly the send/oracle/scope/
egress/non-destructive safety stack a sniper needs; a parallel sender would
re-implement (and risk re-opening) the IP-leak and destructive-traffic anti-goals
the battery forbids.

**Goals.**
1. `agent/battery/templates/rce/{redis,weblogic}/*.yaml` + any new oracle `type`
   needed, reusing `schema.Template/OracleSpec`, `oracle.evaluate`
   (`signature`/`time`/`oob`), `executor.run` + `payload_gate.filter_scenarios`,
   and the standalone battery CLI.
2. Route a staged candidate through the existing `impact_validation.impact_check`
   /`replay.build_send_fn` (fail-closed) path and into the 7-Q gate carrying its
   **own** `service_evidence` kwarg (independent of the battery's
   `battery_evidence` block), per the pattern `db` documented
   (`_route_authz_leads`, injectable `impact_fn`/`skip_fn` for tests).
3. **Non-destructive proof only** — e.g. WebLogic version/admin-console banner
   (HTTP, fits the battery send path directly), Redis unauth `INFO`/`CONFIG GET`
   (see transport caveat below); WebLogic deserialization proof is out-of-band →
   use the battery's pluggable `OOBCollaborator` (weak-by-default under
   `NullCollaborator`), routed over egress.

**Transport scope (operator decision 2026-10-19 — invest in TCP now).** The
battery executor sends **HTTP only** today (`send_fn` = `replay`-style HTTP over
egress). WebLogic's banner/console checks are HTTP and fit directly, but **Redis
`INFO`/`CONFIG GET` is raw RESP over a TCP socket**. Rather than defer Redis, this
workstream **builds an egress-gated TCP transport into the battery now** so Redis
+ WebLogic ship together. The TCP transport is a `send_fn` **variant inside the
battery's existing egress plumbing** (fail-closed; a bare-IP send is a hard
failure) — never a raw socket and never a parallel engine, so the own-sender
anti-goal stays closed. This is a **battery-core change, not a template drop**,
so it is designed and sequenced with `db` (battery owner) and may pull the
battery's **v2 `steps:`/OOB** schema forward (WebLogic deserialization proof is
multi-step + out-of-band via `OOBCollaborator`).

**Non-goals / anti-goals.** No `msfconsole`/destructive payload. No new
aggressive `EXPOSED` tool (battery §3 non-goal) — if a read-only service-enum
tool is genuinely needed, append it to `EXPOSED` only after vetting its
`avoid_when`/`what_for`, per the parity rule. No new replay/promote engine.
**Anti-goal:** rolling our own sender and reopening the bare-IP-leak /
destructive-traffic holes.

**Constraints / dependencies.**
- Battery lives on `worktree-feat-exploit-battery`, **not yet on main** →
  D is authored against that worktree and lands with/after the battery. The TCP
  transport + Redis/WebLogic templates are co-designed with `db`.
- The egress-gated TCP transport is a battery-core addition; WebLogic
  deserialization needs the **v2 `steps:` schema + OOB** — D explicitly drives
  that v2 extension (agreed as a coordinated piece, not a surprise).
- Naming stays distinct from the battery's web-app classes (`service_exploit`
  vs `battery`); if a phase token is ever added, place it after `battery` and
  coordinate the `config.PHASES` edit with `db`.

---

## Proposed sequencing

1. **Immediately (no main dependency):** B's local-tier correctness slice (the
   committed env-gated health test, the loud fallback-visibility signal, the
   per-phase single-model honesty fix); A′ (telemetry-truth); C's `consult.py`
   per-lead failure-tally skeleton.
2. **Cross-terminal agreement, then land:** B's **shared embedder** (GPU infra
   shared by all five sessions — own infra sub-plan) and B's **hybrid-default**
   flip (coordinate with `1c`'s provider work). These unblock local actually
   running in normal flows; B's micro-step expansion follows once local loads.
3. **After `1c` advances main to the merged swarm branch:** finish A′/C edits
   that touch the orchestrator body; wire C's `rag_search(source="arsenal")`
   pull (swarm S2).
4. **Co-designed with `db`, lands with/after the battery:** D — the egress-gated
   TCP transport + Redis & WebLogic templates together, driving battery v2
   `steps:`/OOB for the WebLogic deserialization chain.

## Operator decisions (locked 2026-10-19)

1. **Local tier's role:** the cheap-tier workhorse that runs **in normal flows**
   on low-reasoning / mechanical steps to offload DeepSeek/Claude — not an
   offline-only tier. So B must *make local serve*, not merely surface its
   absence.
2. **VRAM fix:** a **single shared embedder instance** for all sessions (frees
   GPU, keeps embeddings fast) — not CPU embedding, not an ollama VRAM
   reservation. Paired with flipping the **default provider to hybrid**.
3. **Local granularity:** **expand** beyond the three current cheap phases to
   additional mechanical micro-steps (tool-output summary, dedup/canonicalization
   labels, lead canonicalization), auditing that no judgment step goes local.
4. **D scope:** **invest in the egress-gated TCP transport now** so Redis +
   WebLogic ship together, driving battery v2 as needed.

## What's left to the builder

Everything inside each workstream's Goals, subject to the Constraints and the
locked decisions above, once the named merges and the cross-terminal embedder
agreement land. The 7-Q gate remains the sole promoter; `--mock` and injectable
deps stay honest; new behavior is deterministic-first per the repo's design
philosophy.
