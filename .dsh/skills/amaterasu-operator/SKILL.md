---
name: amaterasu-operator
description: How to operate the amaterasu bug-bounty engine from this harness — identity, scope/ROE safety, package rooting, the one-apex rule, and the tool surface.
---

# Amaterasu Operator

## What amaterasu is

An impact-first bug-bounty engine (this repo): a local RAG knowledge base
(bug-bounty writeups + CRITICAL/HIGH CVEs), a scope-gated offensive arsenal
(14 curated tools with rails), 74 hunt skills, and a resumable hunt pipeline
(`recon → fingerprint → triage → cve_analyst → hunt → auth_hunt → validate →
report`). It is LLM-decoupled and already ships a DeepSeek provider.

## Hard safety rules (deterministic — never LLM judgment)

1. **Scope is fail-closed.** Every `amaterasu_arsenal` / `amaterasu_run` call
   REQUIRES an explicit `scope[]`. No scope ⇒ the tool refuses. Out-of-scope
   traffic (including a `Host:` header) invalidates a finding.
2. **No destructive actions.** No writes/updates/deletes, no spam, no account
   creation, no DoS. Aggressive tools (`sqlmap`) require a `justification` and
   run enumeration-safe; destructive flags are refused by the wrapper.
3. **Proof before reporting.** A finding without a demonstrable, in-scope PoC
   is never promoted. Attach the exact request+response as proof.

## Package rooting (critical gotcha)

`python3 -m amaterasu.…` runs from the **parent** directory of the checkout
(the import root), NOT from the checkout itself. The checkout is the session
workspace; its parent is the import root. The `amaterasu_*` tools already do
this for you — only when you fall back to raw `bash` must you `cd` to the
parent first.

## One apex at a time

Never run more than one orchestrator for the same apex, and never dispatch
multiple apexes "in parallel" to cover more ground. Parallelism comes from
*inside* the pipeline (fingerprint workers, hunt waves) and from your own
`subagent`/`workflow` fan-out — not from N orchestrators.

## Tool surface

- `amaterasu_capabilities` — enumerate what amaterasu can do.
- `amaterasu_skill` / `amaterasu_rag` — retrieval-first knowledge (read-only).
- `amaterasu_arsenal` — confirm/expand a specific lead (railed, scope-gated).
- `amaterasu_status` / `amaterasu_report` — monitor a run / read the report.
- `amaterasu_run` — launch the pipeline (foreground for short phase subsets,
  `background=true` for a full run, `mock=true` for an offline dry-run).

Load the companion skills `amaterasu-pipeline` and `amaterasu-active-hunt` for
the detailed playbooks.
