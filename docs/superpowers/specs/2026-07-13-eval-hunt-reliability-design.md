# eval-driven hunt reliability — design (thread b + eval hardening)

**Date:** 2026-07-13
**Status:** approved-for-planning (approach + scenario depth chosen by user; pending spec review)
**Builds on:** the merged eval harness + local-target capability ([[project_eval_harness_baseline]], baseline impact-rate 8%).

## Problem

The first real Juice Shop baseline exposed that the LLM hunt scores ~nothing
(8% impact-rate, entirely from deterministic httpx/nuclei; the hunt produced 5
capped verdicts / 0 confirmed). Three concrete, separable issues block a
trustworthy, improvable measurement:

1. **DeepSeek MCP throttle (thread b).** The default DeepSeek provider's MCP
   bridge (`agent/deepseek/mcp_bridge.py`) builds **every** server in the bundle
   because it ignores the `allowed_tools` filter — the exact filter `--burp off`
   relies on (`agent/orchestrator.py:1367` drops `mcp__burp*` from `allowed_tools`,
   but `provider.py:44` notes the DeepSeek path "ignores it entirely"). Result:
   on the localhost eval (`--burp off`), Burp MCP still loaded; its extension
   surfaced confirm/deny prompts and its calls hit a 30s ktor timeout, so the
   hunt burned turns on a server that should not have been present. This likely
   degrades **every** DeepSeek-default hunt, not just the eval.
2. **Unverified reset.** `reset_fn` restarts the container (which re-seeds Juice
   Shop → 0 solved, verified), but nothing asserts the challenge state is
   actually clean before a scored run — a stale solved flag would silently
   inflate a score.
3. **Thin, flat scenarios.** The manifest is 12 flat entries against a
   107-challenge / 15-category surface, with one aggregate impact-rate. We can't
   see *which vuln classes* the hunt can and can't do.

## Goal

A repeatable, per-vuln-class Juice Shop scoreboard plus the MCP fix that should
unblock the hunt — so the depth work (sub-project #2) has honest, granular signal.

## Part 1 — DeepSeek MCP tool-filter (thread b)

**Fix:** `McpBridge` (and `DeepSeekProvider` that constructs it) honor an
`allowed_tools` filter: a server is only spawned if it exposes ≥1 tool whose
fully-qualified name (`mcp__<server>__<tool>`) matches the allowed list (supporting
the existing `mcp__burp__*` wildcard form). With `--burp off`, `allowed_tools` has
no `mcp__burp*` entry → the burp server is never built → no confirm-prompt, no 30s
timeout, no wasted hunt turns.

- Deterministic + unit-testable: `McpBridge(registry, allowed_tools=[...])` builds
  only the permitted servers; a wildcard (`mcp__chrome__*`) admits a whole server;
  an empty/None filter preserves today's "build all" behavior (back-compat for the
  claude path / tests).
- Thread `allowed_tools` from `DeepSeekProvider.__init__` (it already receives it)
  into the bridge (today it's dropped).
- **Validation:** re-run the Juice Shop baseline after the fix; confirm Burp MCP is
  absent from the run and the hunt no longer caps on MCP timeouts. Impact-rate is
  expected to move (the measurable proof).

**Retry/backoff for slow allowed servers.** Even with the right servers loaded, a
genuinely slow-but-working server can hit the per-call read timeout and cost the
hunt a turn. Add bounded retry with exponential backoff at the `McpBridge.call`
boundary:

- Config `MCP_CALL_RETRIES` (default 2) and `MCP_RETRY_BACKOFF` (default 1.0s →
  1s, 2s between attempts). On a `TimeoutError` (or transport error) from
  `session.call_tool`, sleep the backoff and re-issue, up to the retry cap; then
  fall back to the existing soft `ERROR: MCP call failed (...)` return so the agent
  gets a result instead of a dead turn.
- Emit a `mcp_retry` telemetry event per retry (server, tool, attempt, reason) so
  the cost report shows where time goes.
- **Idempotency caveat (explicit):** a retry re-issues the JSON-RPC `tools/call`,
  which for a mutating tool (e.g. `mcp__burp__send_http1_request` with a POST) may
  re-send the request. The low default cap bounds this; a follow-up can tag
  mutating tools `no_retry`. Keep the default conservative and documented.
- Out of scope: Burp-side auto-approve config.

## Part 2 — Reset hardening

- `reset_fn` recreates a clean target (container restart is sufficient — it
  re-seeds; a full `down`/`up` is the stronger option if restart ever proves
  flaky).
- The runner **asserts the oracle sees 0 solved challenges before dispatching the
  pipeline** (query `/api/Challenges`); a non-clean start **fails the run** rather
  than silently scoring against stale state. Deterministic gate, not LLM judgment.

## Part 3 — Scenarios by vuln class

- Manifest reorganized into **per-category specs**: `eval/specs/juice-shop/<category>.yaml`
  (one file per Juice Shop category — Injection, XSS, Broken Access Control, Broken
  Authentication, Sensitive Data Exposure, XXE, Insecure Deserialization,
  Cryptographic Issues, Unvalidated Redirects, Security Misconfiguration, Improper
  Input Validation, Vulnerable Components, Broken Anti Automation, Security through
  Obscurity, Miscellaneous). `load_manifest` loads + merges the directory.
- **Coverage:** all challenges of **difficulty ≤ 3★** (~52 of 107), expandable to
  higher ★ later.
- **Authoring is mostly mechanical** because impact is now solved-flag-gated (the
  merged oracle fix): each entry needs `{id, vuln_class (= category), challenge_key
  (= the exact /api/Challenges name), difficulty}`. `endpoint_hint` is **optional**
  — it only sharpens the detect stage (partial credit); the headline impact-rate
  depends solely on `challenge_key` + the solved flag. A small generator seeds the
  per-category files from a live `/api/Challenges` snapshot (filter ≤3★), then hints
  are hand-added where cheap.
- **Scorecard gains a per-category breakdown**: impact-rate and points per vuln
  class, alongside the aggregate — so we see exactly which classes the hunt lands.

## Non-goals

- The hunt **depth engine** itself (theory→exploit conversion) — that's sub-project
  #2, measured against this scoreboard, not built here.
- PortSwigger / DVWA / other targets; 4★+ challenges; auth_hunt/replay phases.
- Burp-side confirmation configuration.

## Success criteria

- With `--burp off`, a DeepSeek run builds no Burp MCP session (unit test + a live
  run with Burp absent from telemetry).
- A slow allowed server's timed-out call is retried (bounded, with backoff) and
  emits `mcp_retry` telemetry before the soft-error fallback (unit test with a
  fake slow session).
- Every scored run asserts a clean (0-solved) start or fails.
- The manifest covers ~52 ≤3★ challenges across all 15 categories; the scorecard
  reports per-category impact-rate.
- A fresh baseline is produced and committed; its per-category breakdown is the
  reference sub-project #2 moves. Full suite stays green.
