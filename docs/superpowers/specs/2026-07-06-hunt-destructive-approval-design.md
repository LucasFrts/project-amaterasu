# Human-Approved Destructive Tools — Design (Tranche 2)

**Date:** 2026-07-06
**Status:** Draft (approved for planning)
**Author:** amaterasu maintainers
**Evolves (does NOT replace):** `2026-07-06-hunt-drivable-arsenal-design.md` +
its plan `docs/superpowers/plans/2026-07-06-hunt-drivable-arsenal.md`. That
workstream gives the hunt agent a curated MCP-driven arsenal with two tiers:
**railed-permissive** (nuclei/dalfox/ffuf/…/sqlmap — on by default, arg-rails +
justification + audit) and **hard-excluded** (msfconsole, upload/file-write — the
agent never reaches them). This tranche adds the **missing third tier** on top of
that same `arsenal-mcp` server, `EXPOSED` table, and `_run` router — it does not
change tier 1 or tier 2. Build tranche 1 first; this depends on its server + `_run`.

## Problem

Tranche 1 draws a hard line: a *truly destructive* tool (msfconsole/post-exploit,
file-write/upload mutators, anything that can persist, pivot, or damage) is
excluded from `EXPOSED` entirely, so the agent can never drive it. That is correct
as a default — but it means a real lead whose only decisive confirmation is a
destructive action is simply abandoned. There is no path between "auto-run it"
(unsafe) and "never run it" (leaves impact unproven).

What is missing is a **per-invocation human-approval escalation**: when the agent
judges that the next step is a destructive tool, it should be able to *ask* — state
the tool, the target, the exact args, and why — and run it **only** after an
explicit human yes, scoped to that one call.

## Two runtimes, two approval flows (the core constraint)

amaterasu runs the same hunt pipeline two ways, and a human is present in only one:

| Runtime | Human present? | Approval flow |
|---|---|---|
| **Interactive plugin** (`/amaterasu-hunt`, Claude Code) | Yes | Agent emits a destructive request → the Claude Code main loop surfaces it to the user (tool + target + args + why) → user approves/denies → on approval, a one-shot grant is minted and the agent re-dispatches to run exactly that call. |
| **Headless orchestrator** (`python3 -m amaterasu.agent.orchestrator`) | **No** | The agent **must not block** on a human. The request is recorded to the blackboard + surfaced on the dashboard; the run continues. A human approves **asynchronously** via the dashboard; the grant is drained at the next hunt boundary (the existing `directives.jsonl` channel) and the lead is re-hunted on the next pass. |

**Non-negotiable:** the headless path never fakes a blocking prompt. No human →
record + skip + surface for async approval + resume on re-run. This mirrors how the
run is already resumable (already-`tested` keys are skipped).

## Design — build on tranche 1, add a tier

### 1. A third curation tier: `DESTRUCTIVE`

Alongside tranche 1's `EXPOSED` table, add a separate `DESTRUCTIVE` table in
`agent/mcp/arsenal_mcp_server.py` — same shape (`name → {description, safe_args,
deny_flags}`) for the tools that require human approval (e.g. `msfconsole` behind a
fixed non-interactive resource template, `fuxploider`/`multipart-mutator` upload
tools). These are registered as MCP tools **only** when a run opts into the
escalation feature (`AMATERASU_DESTRUCTIVE_APPROVAL=1`, default off) — so a default
run's tool surface is byte-for-byte tranche 1's. Each `DESTRUCTIVE` MCP tool body
does **not** call `run_tool` directly; it returns a structured *request*:

```python
{"status": "needs_destructive_approval", "tool": name, "target": target,
 "args": [...], "justification": "<why this lead needs it>"}
```

### 2. Approval mediation mirrors the existing `is_consult` pause/re-dispatch

The hunt loop already recognizes a special agent reply and re-dispatches:
`consult_mod.is_consult(data)` → `_run_consult(...)` → re-hunt. Add a sibling:

- `is_destructive_request(data) -> bool` — a reply with
  `status == "needs_destructive_approval"`.
- `handle_destructive_request(req, *, interactive, approver, grant_store, elog,
  budget) -> Optional[grant]`:
  - **budget-bounded** (like `consult_budget`): at most `DESTRUCTIVE_BUDGET`
    requests per run; over budget → auto-deny with a recorded reason.
  - **interactive:** call `approver(req)` (the plugin surfaces an `AskUserQuestion`
    with tool/target/args/why). On yes → mint a grant, re-dispatch to run the tool.
  - **headless:** write the request to the dashboard steering surface
    (`directives.jsonl` request record) and to the blackboard
    (`sd.state["pending_destructive"]`), emit a `destructive_request` event, and
    return `None` (no grant this pass — the lead is left for a resumed run).

### 3. One-shot, target-bound grant (never a run-wide toggle)

A grant is a single-use nonce bound to `tool + hash(target) + hash(sorted(args))`:

```python
grant = f"{tool}:{sha256(target)[:12]}:{sha256(args_norm)[:12]}"
```

The wrapper's destructive call path accepts the tool **only** when the incoming
`(tool, target, args)` hashes to an *unspent* grant in the grant store; it then
**spends** it (removes it) before calling `run_tool(..., confirm=True)`. So one
approval authorizes exactly one call against exactly one target with exactly those
args — re-running the same tool needs a fresh approval. Approving does **not** widen
the run. The grant store is:

- **interactive:** in-memory for the session (the plugin holds it).
- **headless:** a scope-gated line in `directives.jsonl` (a human wrote it via the
  dashboard), drained at the hunt boundary exactly like existing steering
  directives, and re-checked against the scope gate before it is honored.

### 4. Safety layers — all of tranche 1's, plus approval

1. **Scope gate (fail-closed)** — unchanged; a destructive tool still passes through
   `run_tool` with `AMATERASU_SCOPE_FILE`; an out-of-scope target is refused (126)
   regardless of any grant. **A grant never bypasses scope.**
2. **Egress** — unchanged; no `allow_bare`; the destructive call inherits the run
   tier and cannot leak the bare IP.
3. **Human approval** — the new gate; no grant → the tool is never executed, only
   *requested*.
4. **Arg-rails** — the `DESTRUCTIVE` table keeps `deny_flags`/`safe_args`, so even an
   approved destructive call runs in a constrained mode (e.g. msfconsole with a
   fixed non-interactive resource; no arbitrary `--script`).
5. **Runner confirm** — destructive tools keep `requires_confirmation: true`; the
   wrapper passes `confirm=True` only after spending a valid grant.
6. **Audit** — every request, decision (approved/denied/over-budget), and execution
   emits an event (`destructive_request` / `destructive_decision` /
   `arsenal_aggressive`), so the whole escalation is reconstructable in
   `cost_report` and the dashboard.

### 5. Post-PoC scope audit — unchanged; still applies to the destructive result.

## Data Flow

```
hunt agent  ── decides a DESTRUCTIVE tool is the next step ──▶
   mcp__arsenal__arsenal_<dtool>(target, justification, args)
      │  (registered only if AMATERASU_DESTRUCTIVE_APPROVAL=1)
      ▼  returns {status:"needs_destructive_approval", tool, target, args, why}
hunt loop: is_destructive_request(data) == True
      │
      ├─ interactive plugin ─▶ AskUserQuestion(tool/target/args/why)
      │        approve ─▶ mint 1-shot grant ─▶ re-dispatch ─▶ wrapper spends grant
      │        deny    ─▶ record destructive_decision{denied}; agent moves on
      │
      └─ headless ─▶ write request to directives.jsonl + sd.pending_destructive
               emit destructive_request; DO NOT block; continue the run
               (human approves later on the dashboard → grant line → drained at
                the next hunt boundary → lead re-hunted → wrapper spends grant)
      ▼
wrapper (grant valid + unspent) ─▶ arg-rails ─▶ run_tool(confirm=True, scope_file, egress)
      ▼  ToolResult ─▶ _summarize ─▶ attaches as `response` evidence (tranche-1 Task 7)
```

## Non-Goals

- **Not changing tranche 1's default surface.** With
  `AMATERASU_DESTRUCTIVE_APPROVAL` unset, this tranche is inert — the agent sees
  exactly the tranche-1 tools.
- **Not a run-wide unlock.** No env toggle grants a destructive tool for the whole
  run; every execution needs a fresh, target+args-bound, single-use approval.
- **Not auto-approval / no "remember my choice".** Each destructive call is its own
  decision. (A future "approve all sqlmap on this host for 10 min" is explicitly out.)
- **Not bypassing scope or egress.** A grant authorizes *a tool on an in-scope
  target over the run's egress*, nothing more.
- **Not blocking a headless run.** Async-only there.

## Config / surface changes (summary)

| Key | Default | Effect |
|---|---|---|
| `AMATERASU_DESTRUCTIVE_APPROVAL` | unset (off) | when `1`, register the `DESTRUCTIVE` MCP tools (request-only bodies) |
| `DESTRUCTIVE_BUDGET` (config.py) | small int (e.g. 3) | max destructive requests honored per run |
| `DESTRUCTIVE` table (server) | — | curated destructive tools + `safe_args`/`deny_flags` |
| grant store | in-mem (plugin) / `directives.jsonl` (headless) | one-shot, target+args-bound nonces |
| events | `destructive_request`, `destructive_decision` | full audit of the escalation |

## Risks & Mitigations

- **Grant reuse / widening** → grant is single-use and bound to `tool+target+args`
  hashes; spent before exec; a second call needs a new approval.
- **Approval fatigue / request spam** → `DESTRUCTIVE_BUDGET` per run; over-budget
  auto-denies with a recorded reason (visible in `cost_report`).
- **Headless deadlock** → never blocks; records + surfaces + resumes. A run with no
  human simply never runs the destructive tool (safe default).
- **Scope bypass via a stale grant** → the grant is re-checked against the scope
  gate at drain time; an out-of-scope or expired grant is dropped.
- **Confused-deputy (grant minted for A, spent on B)** → the wrapper recomputes the
  hash from the *actual* incoming `(tool,target,args)` and matches; a mismatch is
  refused.

## Interaction with the confirm-or-die reform

Same as tranche 1 Task 7: an approved destructive tool's result is a machine
`response` that feeds `proof_check` for a `confirmed` verdict — the strongest
possible evidence, now reachable for the leads that previously had no in-scope,
non-destructive proof path.

## Rollout / Ordering

1. **Land tranche 1 (the drivable-arsenal plan, Tasks 1–8) first** — this tranche
   imports its `arsenal-mcp` server, `EXPOSED`/`_run`, and the confirm-or-die
   evidence attachment.
2. Add the `DESTRUCTIVE` table + request-only tool bodies (registered under
   `AMATERASU_DESTRUCTIVE_APPROVAL=1`) + `is_destructive_request` + the grant store.
   Unit-test grant mint/spend/mismatch, budget, and the headless record-and-skip.
3. Wire the interactive approver in the plugin command (AskUserQuestion surface) and
   the headless `directives.jsonl` request/grant records + hunt-boundary drain.
4. `--mock` end-to-end for both flows (fake approver yes/no; fake directives line).
5. Live slice: one approved destructive call closes a lead, one denied call is
   recorded and skipped.

## Success Criteria (measurable)

1. With `AMATERASU_DESTRUCTIVE_APPROVAL` unset, the agent's tool surface equals
   tranche 1's exactly (no `DESTRUCTIVE` tools advertised).
2. A destructive MCP call returns a `needs_destructive_approval` request and does
   **not** exec until a matching grant is spent.
3. A grant runs exactly one call: re-issuing the same `(tool,target,args)` after the
   grant is spent is refused; a mismatched target/args is refused.
4. Headless: a destructive request is recorded + surfaced and the run continues
   without blocking; a later dashboard approval causes the lead to run on re-hunt.
5. Interactive: the plugin shows tool+target+args+why; on approval the tool runs; on
   denial it is recorded and the agent proceeds.
6. Every request/decision/execution is auditable in `events.jsonl` and summarized by
   `cost_report`.
7. Scope + egress hold under an approved grant (out-of-scope target still 126).

---

**Spec complete.** A strictly additive third tier on tranche 1: destructive tools
become reachable **only** through per-call human approval, one-shot and
target-bound, async in headless and interactive in the plugin — permissive at the
extreme edge, secured by an explicit human yes on top of every existing gate.
