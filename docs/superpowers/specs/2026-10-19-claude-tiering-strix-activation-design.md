# Claude-Opus Tiering + Strix Activation — Design

Status: Draft for approval (brainstorming output; plan not yet written)
Date: 2026-10-19
Author: amaterasu-cf (coordinate with amaterasu-1c on the senior-provider seam)

## Why / intent

Two findings from the model-allocation audit (2026-10-19) drive this:

1. **The "senior" tier buys no real capability.** `MODEL_HEAVY == DS_PRO`
   (`config.py:401`) — the senior consult runs the *same* DeepSeek model as the
   mid tier, differentiated only by thinking level. There is no genuine
   reasoning uplift at the exact moments the hunter is stuck (blocked, chaining,
   unknown surface), unless the operator manually passes `--senior-provider
   claude-code`. Meanwhile the account has a **Claude Max 5x subscription**: opus
   via the `claude -p` CLI (`ClaudeCodeProvider`) is **covered by the
   subscription, not metered per-token**, so spending it on low-volume,
   high-leverage judgment calls is both higher quality *and* cheaper than the
   metered DeepSeek path.

2. **Strix's AI is dead-on-arrival.** The external `strix` autonomous-pentest
   tool needs its own LLM (`STRIX_LLM` + `LLM_API_KEY`, litellm-style). Our
   integration only *declares* those for `host_env_passthrough`
   (`arsenal/tools.yaml:863`) but never sets them — they are in no `.env` file
   and not aliased from `DEEPSEEK_API_KEY`. So strix launches with no model/key
   and produces nothing or **hangs** (`runner.py:331` `proc.communicate()` has no
   timeout). It also carries a **CONFIRMED real-IP-leak warning (2026-10-17,
   `tools.yaml:841-862`)** with the iptables seal "not yet started", yet
   `strix_exploit` is a default auto-phase.

The principle this design applies: **premium model where the call count is
small and the decision value is high; cheap/local where volume is large.**
Opus for the low-volume judgment calls (senior consult, report, validate);
DeepSeek for the high-volume loops (hunt, triage, and strix's own agentic
loop); DeepSeek is always the automatic fallback when Claude rate-limits or
fails.

## Decisions locked (operator, 2026-10-19)

1. **Opus phases:** `senior/consult`, `report`, `validate` → Claude opus via
   `claude -p`, each with automatic DeepSeek fallback. (`cve_analyst` stays
   DeepSeek; `strix` and `hunt` stay DeepSeek — high volume.)
2. **Strix model:** `STRIX_LLM=deepseek/deepseek-v4-pro` (litellm; `LLM_API_KEY`
   = our DeepSeek key). Strix is a high-volume agentic loop under a `$5` run
   cap — opus would exhaust the cap doing little; deepseek-pro gives reasoning
   quality with enough iterations.
3. **Strix safety:** wire the key **and** add a subprocess timeout **now**; the
   `strix_exploit` auto-phase stays gated so it **never auto-runs against a real
   (non-loopback/non-eval) target** until the egress iptables seal lands (that
   seal is a separate, later task). Strix AI is thus immediately usable+safe on
   eval/loopback (no external target to leak to) and blocked on real targets
   until sealed.
4. **Fallback is loud:** an opus→deepseek fallback emits a telemetry
   `provider_health`-style event (reuse the pattern shipped 2026-10-19), so a
   silent all-DeepSeek degrade (Claude down/rate-limited) is visible, never
   masked.

## Tier spectrum (target)

`qwen3.5:2b (mechanical, free/local)` → `deepseek-v4-flash (cheap bulk)` →
`deepseek-v4-pro (judgment / high-volume loops)` → `claude-opus (low-volume,
high-leverage judgment)`.

Per-phase, before → after:

| Phase | Now | Target | Volume | Why |
|---|---|---|---|---|
| recon, fingerprint, strix_exploit(orchestration), battery | no LLM | unchanged | — | deterministic |
| triage | flash / pro(top) | unchanged | high | dynamic already good |
| cve_analyst | pro (static) | unchanged (deepseek) | med-high | opus too costly here; revisit as a deepseek-side dynamic later |
| hunt / auth_hunt | flash↔pro dynamic | unchanged | high | high volume → stays deepseek |
| **validate** | pro + thinking=high | **opus (fallback ds-pro)** | med | 7-Q gate; opus cuts false-positives (16 last eval) |
| **report** | flash | **opus (fallback ds-pro)** | low (1/finding) | submission quality = what a human triager reads |
| **senior/consult** | pro + thinking=max | **opus default (fallback ds-pro)** | low, gated | real uplift at the bottleneck |
| payload_smith | pro + thinking=high | unchanged | low-med | leave for now |
| **strix (its own AI loop)** | unset → DOA | **deepseek-v4-pro** | very high | litellm; budget-capped loop |

## Workstream 1 — Per-phase opus routing + loud DeepSeek fallback

**Intent.** Route only `senior`, `report`, `validate` to Claude opus, each
auto-falling back to DeepSeek on failure, without forcing the whole run onto
Claude (today `--provider claude-code` is all-or-nothing) and without breaking
the existing global `--provider` / per-phase DeepSeek map.

**Goals.**
1. A **`FallbackProvider`** wrapper (new, in `agent/`): wraps a primary
   (`ClaudeCodeProvider`, opus) and a fallback (`DeepSeekProvider`); `complete`
   tries primary, and on failure calls the fallback, emitting a loud
   `provider_health{primary_failed, phase, reason}` event. Injectable deps;
   never raises past the fallback.
   - **Failure trigger (settled from review):** `ClaudeCodeProvider.complete`
     does NOT raise or return nonzero — on timeout / `is_error` / usage-limit it
     returns `""` (`provider.py:109-130`). So the wrapper's trigger is an
     **empty/whitespace** primary result (plus a defensive `except`). The
     DeepSeek fallback itself CAN raise (`LimitHit`, `deepseek/provider.py:129`),
     so the wrapper catches that too to honor "never raises past the fallback".
   - **Model contract (settled from review):** the wrapper holds the **opus
     primary model id fixed internally** (e.g. `claude-opus-5-5`) and takes the
     **DeepSeek fallback id as its `model=` arg**. So existing call sites that
     pass `pick("validate")`/`pick("report")` (DeepSeek ids) stay unchanged in
     their `model=`; only the *provider object* they receive is swapped to the
     wrapper. This avoids `claude --model deepseek-…` (which would always-empty →
     always-fallback) and needs no opus id threaded through call sites.
   - **Loud-event wiring (settled from review):** `run()` only sets
     `provider.event_log` on the MAIN provider (`orchestrator.py:1206-1207`); the
     senior/opus provider is constructed (`~3017-3020`) and never gets it, so
     today the senior opus path emits no telemetry. The wrapper MUST expose a
     settable `event_log` attribute (like `ClaudeCodeProvider`/`_OllamaCaller`)
     and the plan MUST wire it, or the loud fallback is silent — defeating the
     anti-goal. Reuse `_emit_provider_health`'s `log.subsystem(...)` shape
     (`ollama_provider.py:232-243`).
2. A **per-phase opus policy** — reuse the swarm's `senior_provider` seam
   (merged) rather than invent a parallel one. `validate` dispatches via
   `run_agent("validate", provider=, model=pick("validate"))` inside
   `_validate_candidate` (`orchestrator.py:326-330`); `report` via
   `run_agent("report", provider=, model=pick("report"))` (`:2651-2654`). Thread
   the opus-fallback wrapper as the `provider` at these two sites (a body change
   to `_validate_candidate` is allowed — only `_run_consult`'s signature is
   off-limits). Every other phase keeps the default DeepSeek provider + per-phase
   model map.
   - **Construction (settled from review, coupled to operator Q1):** today
     nothing is opus-by-default — `senior_provider` is built only on
     `--senior-provider claude-code` (default `none` → DeepSeek+heavy). If the
     operator chooses **default-on**, the wrapper becomes the default
     `senior_provider` when a Claude backend is detected, and the same object is
     threaded to the validate/report sites (the `--senior-provider` default
     meaning changes to "claude-if-available"). If **opt-in**, it stays behind
     the flag. Decide the construction path from operator Q1's answer.
3. Opus is used **only when a Claude backend is available** (Max subscription
   present); with no Claude backend the policy degrades to the current DeepSeek
   tiers (so `--mock`, CI, and a DeepSeek-only operator are unaffected).

**Non-goals / anti-goals.** Not routing hunt/triage/strix/cve_analyst to opus
(high volume). Not changing the `_run_consult` **signature** or its call sites
(~1740/1829) — those now carry 1c's `senior_provider/senior_model/verify_fn`;
coordinate with 1c and reuse that seam. **Anti-goal:** a silent all-DeepSeek
fallback that hides a Claude outage.

**Constraints / parity.** The senior-provider routing is 1c's (merged). The
report/validate dispatch sites are in `orchestrator.py` — coordinate the edits
with 1c (same file), keep them out of the hunt-region seams (~1483/~2015). The
`FallbackProvider` itself is a new file, uncontested.

## Workstream 2 — Strix AI activation (DeepSeek-pro) + timeout + real-target gate

**Intent.** Make strix's AI actually run (deepseek-pro), stop it hanging, and
keep it off real targets until the egress leak is sealed.

**Goals.**
1. **Wire the LLM:** set `STRIX_LLM=deepseek/deepseek-v4-pro` and `LLM_API_KEY`
   (= the DeepSeek key) into `os.environ` before the strix launch, so the
   existing `host_env_passthrough` (`tools.yaml:863`) actually carries them.
   Prefer deriving them in `load_env`/config from `DEEPSEEK_API_KEY` +
   overridable `.env` slots, so no secret is duplicated.
2. **Subprocess timeout:** bound `run_container_agent`'s `proc.communicate()`
   (`runner.py:331`) with a wall-clock timeout (kill + return nonzero on
   expiry), so a mis-/unconfigured or stuck strix can't hang the run.
3. **Real-target gate:** the `strix_exploit` auto-phase must NOT run against a
   real target (non-loopback, non-eval) until the iptables egress seal lands.
   Gate it to loopback/eval targets, or behind an explicit opt-in flag, keeping
   `requires_confirmation`/absence-from-`EXPOSED` as today. Findings stay
   **hypotheses only** (unchanged).
   - **Settled from review:** the dispatch today hardcodes `egress="proxy"`
     against `target_url(apex_host)` with no gate (`orchestrator.py:2599-2615`).
     Two coupled fixes: (a) gate the auto-run on a loopback/eval signal — use the
     existing `_is_loopback_target` (`runner.py:201`) / `loopback_host_egress`
     (`targeturl.py:22`) check; a real target → skip with a
     `strix_exploit_skipped reason=real_target_unsealed` event (not run). (b) On
     the loopback/eval path, run strix with **`egress="direct"` (no proxy)**, not
     `"proxy"` — the proxy path to `localhost:PORT` is the same shape as the
     confirmed 2026-07-16 chrome loopback-proxy hang, so proxying would make
     strix unrunnable on the eval target (mirror `chrome_should_egress_proxy`'s
     loopback carve-out). Real targets stay blocked (proxy path is moot until the
     seal), so the leak stays closed.

**Non-goals.** The iptables egress seal itself (separate, larger task — it is
the precondition for ungating strix on real targets). Not adding strix to the
MCP `EXPOSED` allowlist. Not changing strix's hypotheses-only ingest.

**Constraints.** `.env` carrying a live `DEEPSEEK_API_KEY` must stay gitignored
(verify). Strix launch is host-side CLI (`engine: container-agent`); the egress
bridge stays mandatory (`strix_bridge.py`).

## Workstream 3 — Config/env slots + stale-naming cleanup

**Goals.**
1. Add documented slots to `.env.example`: `STRIX_LLM`, `LLM_API_KEY` (with a
   comment that they default from `DEEPSEEK_API_KEY`), and an optional
   `ANTHROPIC`/Claude note for the opus phases (the `claude -p` CLI uses the
   logged-in Max subscription, so likely no key slot — document which).
2. Rename/retire the stale `TRIAGE_SONNET_CAP` and the "sonnet/haiku" comments
   (`config.py:410`, `orchestrator.py:1367-1368`) — everything is DeepSeek now;
   the names mislead anyone reasoning about tiers. Pure rename, no behavior.

## Operator decisions (locked 2026-10-19)

1. **Opus default-on** for senior/report/validate whenever a Claude backend is
   available, falling back to DeepSeek only when it is not. The
   `--senior-provider` default changes to "claude-if-available" (was `none`);
   `--mock`/no-Claude/DeepSeek-only runs degrade cleanly to the DeepSeek tiers.
2. **Immediate fallback** — an empty Claude result (rate-limit / error /
   timeout) drops straight to DeepSeek, no retry; the loud `provider_health`
   event records it. No added latency.
3. **Auto-alias the strix key** — derive `STRIX_LLM=deepseek/deepseek-v4-pro`
   and `LLM_API_KEY` from the existing `DEEPSEEK_API_KEY` (zero operator setup);
   both remain overridable by explicit `.env` slots.

## Sequencing

1. Workstream 1 `FallbackProvider` (new file, uncontested) + its tests — now.
2. Workstream 3 config/env slots + naming cleanup — now (trivial, uncontested).
3. Workstream 1 per-phase routing for report/validate — coordinate with 1c
   (same orchestrator file), after confirming the senior-provider seam shape.
4. Workstream 2 strix wiring + timeout + gate — now (arsenal/runner + config +
   tools.yaml), independent of 1 and 3.
5. (Separate later plan) the iptables egress seal that ungates strix on real
   targets; and the deferred ollama shared-embedder/hybrid-default work.

## What's left to the builder

Everything in each workstream's Goals, subject to the Constraints and the locked
decisions, once the operator answers the three open questions and the 1c seam is
confirmed. 7-Q gate stays the sole promoter; `--mock`/injectable deps stay
honest; DeepSeek stays the default bulk tier and the universal fallback.
