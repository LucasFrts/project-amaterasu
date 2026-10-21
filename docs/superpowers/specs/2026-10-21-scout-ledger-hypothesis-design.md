# Scout + Ledger + Hypothesis Layer — Design

**Date:** 2026-10-21
**Owner:** bug-bounty-10 (cross-session coordination: pinged amaterasu-98 for conflict
check against today's 3 parallel brainstorm docs — perceive-think-act-loop,
qwen-active-exploration-bots, agentic-parallelism — no response received as of writing;
builder should re-check `BACKLOG.md` §3c before merging if that response lands first).
**Baseline:** main @ `74a5fcf`.
**Conflict check result (amaterasu-98, confirmed):** zero file collision against
their perceive-think-act-loop + mini-bots track (`agent/browser_backend.py`,
`agent/perceive_think_act.py`, `agent/explore_bot.py`, `agent/ollama_provider.py`,
`agent/orchestrator.py` phase dispatch, `agent/config.py` PHASES). One semantic
overlap, not a blocker: this doc's specific-hypothesis role and their `explore_bot`
both ultimately feed `vuln_class` guesses into `Subdomain.suspected` — the former
pre-run, the latter during the `explore_bot` phase. `triage.py`'s existing
`merge_suspected` already handles multiple producers writing that sink, so this is
an additional producer, not a new problem — noted for the builder, no design change
needed.

## Intent / why

Amaterasu's hunt pipeline (recon→…→report, see `CLAUDE.md`) is sophisticated and
produces real findings — `targets/privy.io/findings/F02a` (postMessage origin
validation in a published wallet SDK, live PoC) is proof the machine works. But a
survey of all 11 engaged apexes under `targets/` (2026-10-21) found a pattern that has
nothing to do with hunt quality:

- **Most apexes are stalled mid-phase, indefinitely.** `airbnb.com` stuck in `triage`,
  `chaturbate.com` in `fingerprint`, `stripchat.com` in `recon`, `polygon.technology`
  in `cve_analyst`. `snapchat.com` (396 hosts) tested only 14 hosts, halted on a
  session limit — 4+ months ago, never resumed (see memory `snapchat-hunt-run`).
  Nothing watches `state.json` mtimes or alerts that a run died mid-flight.
- **Scope size is not chosen for ROI.** `tiktok.com` ran recon across 3226 hosts to
  completion (`phase: report`) and surfaced zero findings — a huge token/time spend
  with no signal on how saturated that scope already is relative to a smaller,
  fresher program.
- **There is no program-selection step at all.** Every apex so far was hand-picked.
  `mcp__plugin_amaterasu_hackerone__get_program_stats` and `search_disclosed_reports`
  exist and are wired into the plugin's MCP config but nothing in the codebase calls
  them to compare candidate programs before committing a hunt budget.
- **A promising lead can still die of neglect even when the pipeline works
  correctly.** (Note: the privy.io F02a finding itself was in fact submitted and the
  program did not accept it — not an instance of this gap. But nothing in the repo
  would have caught it if it HAD been left unsubmitted; the only reason it's known is
  that the operator remembered by hand.) The gap is real even though that specific
  finding wasn't a casualty of it: there is no structural record of "found →
  submitted → outcome" anywhere, so the operator is the only mechanism preventing
  future finds from rotting on disk.

This design adds a layer **above** the orchestrator — cross-program, pre-run and
post-run — rather than touching the hunt loop itself. It answers three questions the
hunt pipeline was never built to answer: *which program should get budget next*,
*what should the first hypothesis be*, and *did this finding ever get closed out*.

## Goals

- **G1 (Ledger).** Every finding that reaches `confirmed` in any apex's `state.json`
  is tracked centrally through to a terminal status (`submitted`/`paid`/`rejected`/
  `withdrawn`), with staleness visible (days since last status change).
- **G2 (Scout).** A standalone command ranks a list of candidate HackerOne programs by
  a combined signal (bounty range × under-scanned signal) using the existing
  `hackerone` MCP tools, producing a reviewable shortlist — not an auto-launch.
  Programs the Ledger shows as having rejected a given vuln class recently are
  down-weighted for that class (not excluded entirely — a rejection on one host/report
  doesn't prove the whole class is dead program-wide).
- **G3 (Hypothesis layer).** Two new pre-run roles — **broad** (scope/history →
  under-tested area) and **specific** (stack/fingerprint + RAG/CVE → likely class) —
  produce a short ranked hypothesis list for a chosen apex *before* the orchestrator's
  `state.json` is created, and that hypothesis seeds the orchestrator's phase/skill
  selection (exact mechanism: see "The decided how" below).
- **G4.** None of the three pieces are allowed to weaken or bypass the existing scope
  gate, ROE, or 7-Question validate gate. They change *what gets hunted and when*,
  never *what counts as confirmed*.

## Non-goals

- Not touching `agent/hunt.py`, `agent/validate.py`, `agent/battery/`,
  `agent/strategist.py`, or any in-hunt-loop reasoning — those are owned by the hunt
  pipeline and (per `BACKLOG.md` §3b) by today's parallel brainstorm tracks.
- Not building the watchdog/auto-resume mechanism for stalled runs in this doc. That's
  a real, separate gap (named in "Why" above) but it's an operational/infra concern
  (cron + process liveness, closer to `runlock.py`/`notify.py`) distinct from the
  program-selection and submission-tracking concerns this doc covers. Flagged as a
  natural follow-up, not built here.
- Not adding Bugcrowd/Intigriti support. HackerOne only, v1 — the MCP tooling for it
  already exists; other platforms would need new MCP wiring first.
- Not making Scout or the Hypothesis layer autonomous. v1 is operator-reviewed: Scout
  prints a ranked list, the operator picks a program; the Hypothesis layer prints its
  hypotheses, the operator (or a thin script) launches the orchestrator with them.
  Full autonomy (Scout auto-launching runs) is an explicit later phase, not v1.

## Anti-goals

- **A1.** Scout must never auto-launch a hunt. It is a decision-support tool, not a
  scheduler, until the operator has watched it run and trusts the ranking.
- **A2.** The Hypothesis layer must never cause the orchestrator to skip the
  deterministic scope gate, recon, or fingerprint steps — it narrows *where attention
  goes first within an already-scoped run*, it does not replace recon with a guess.
  A hypothesis that turns out wrong must degrade to the normal unguided pipeline, not
  dead-end the run.
- **A3.** The Ledger must never be the *only* record of a finding — it indexes/tracks
  what's on disk in `targets/<apex>/findings/`, it doesn't replace those files or
  become a second source of truth that can drift from them.
- **A4.** Down-weighting a program/class in Scout from Ledger rejection history must
  never fully exclude it — a rejection is a signal, not a permanent ban (programs
  change policy, triagers differ, reports differ in quality).

## Constraints

- Follow existing package conventions: own `tests/`, own `config.py` if needed,
  external deps (HTTP calls, MCP clients, filesystem paths) injectable so tests stay
  offline (matches every existing package's `--mock`/fake-provider discipline).
- Deterministic code wherever judgment isn't required (Ledger is pure code; Scout's
  ranking math is pure code — only the two Hypothesis roles are LLM calls, consistent
  with `CLAUDE.md`'s "LLM only where judgment is genuinely required").
- Must not require any new credentials beyond what the existing `hackerone` MCP server
  already needs.
- Offline test suite stays green; new packages get their own `python3 -m pytest
  scout/tests` / `ledger/tests` entries, discoverable the same way `agent/tests` is.

## The decided how

### Ledger (`amaterasu/ledger/`)

**`program` vs `apex`, resolved:** a HackerOne program is N:1 over apexes — it
typically covers multiple in-scope domains, each of which may get its own
`targets/<apex>/` run. `program` and `apex` are therefore separate fields, never
collapsed. Scout (below) ranks at the `program` level; after a program is chosen, a
new enumeration step lists its candidate apexes so the operator picks which one(s)
actually get a `targets/<apex>/` run. **Source for that listing, verified against
live code:** `get_program_policy(program)` (`dependencies/mcp/hackerone-mcp/server.py`)
already returns `structured_scopes` — a list of `{type, identifier, bounty_eligible,
submission_eligible, instruction}` straight from H1's GraphQL API, including
`asset_type` (e.g. `URL`, `OTHER`) and `asset_identifier` (the domain/wildcard). This
is the real, live source for apex candidates — `scope_checker.py`'s CSV/wildcard
parser stays the *gate* once an apex is chosen and a `00-scope.md`/program.txt exists
for it (unchanged), but it does not itself enumerate a program's assets; Scout's
listing step reads `get_program_policy`, not `scope_checker.py`.

- **Storage:** a single file, `amaterasu/ledger/ledger.json` (gitignored, like
  `targets/`) — a flat list of records:
  ```json
  {
    "id": "privy.io-F02a",
    "program": "privy.io",
    "apex": "privy.io",
    "vuln_class": "postmessage-origin-validation",
    "finding_path": "targets/privy.io/findings/F02a-doc.md",
    "status": "rejected",
    "severity": "medium",
    "history": [
      {"status": "confirmed", "at": "2026-09-02T22:53:00Z"},
      {"status": "submitted", "at": "2026-09-04T00:00:00Z"},
      {"status": "rejected", "at": "2026-09-10T00:00:00Z", "note": "program: out of scope for this reward tier"}
    ]
  }
  ```
  `program` may repeat across many records (one per apex, one per finding); `apex`
  identifies the specific `targets/<apex>/` run a finding came from.
- **`vuln_class` is a canonical token, not free text.** It MUST be produced via the
  existing `vuln_catalog.normalize_vuln_class(vc, *, elog=None, caller=None)`
  normalizer (already used by the validate-conversion track for the same reason:
  canonical tokens are the only way two different write-ups of the same bug class
  match for down-weighting). **Verified against live code:** this function never
  rejects or returns a sentinel — it lower-cases/strips the input, collapses known
  aliases (`_CANON_ALIASES`, e.g. `"broken-access-control"` → `"auth-bypass"`), and
  passes an unrecognized token straight through unchanged (a deliberate choice per
  its own docstring — guessing at an unknown token risks silently merging distinct
  findings). Ledger/Scout/Hypothesis code calls it with `caller="ledger"` /
  `caller="scout"` / `caller="hypothesis"` and an `elog` (the same `EventLog`-shaped
  telemetry sink `agent/` already threads everywhere) so an unrecognized class still
  surfaces as a `vuln_class_unrecognized` event rather than silently affecting
  nothing — no new "unclassified" state needed; the existing function's own
  telemetry hook covers this.
- **Writer:** a small CLI (`python3 -m amaterasu.ledger.cli add|update|list`) — not an
  automatic hook off `orchestrator.py` in v1 (avoids touching orchestrator internals,
  per non-goals). The operator (or a thin wrapper script) records a status change
  after each real-world action (submitted a report, got a verdict). This is
  intentionally manual-first: automating "detect a new confirmed finding in
  `state.json` and open a ledger record" is a cheap, obvious follow-up once the manual
  shape is proven.
- **Reader / staleness report:** `python3 -m amaterasu.ledger.cli stale --days 7` lists
  every record whose latest status is `confirmed` (not yet `submitted`) older than N
  days — directly answers "what have we found and sat on."
- **Scout feed:** `ledger.query(program=..., vuln_class=...)` returns the rejection
  history Scout's ranker reads (G2).

### Scout (`amaterasu/scout/`)

- **Command:** `python3 -m amaterasu.scout.rank --programs <file-or-names>`.
  **Resolved against live code:** `dependencies/mcp/hackerone-mcp/server.py` exposes
  only `get_program_policy(handle)` / `get_program_stats(handle)` / the degraded
  `search_disclosed_reports` — no program-discovery/listing call exists. There is no
  `--discover` in v1; the operator always supplies a starting list of program
  handles (e.g. from H1's own directory browsed manually, or a prior candidate list).
  A discovery mechanism is a real future gap, not built here.
- **Signal, per program (each a 0–1 normalized sub-score, combined — exact weights
  left to the builder, starting point 50/50):**
  - **Payout signal:** from `get_program_stats` — bounty range / average payout.
    Higher is better.
  - **Under-scanned signal — revised, `search_disclosed_reports` is degraded.**
    Verified against `dependencies/mcp/hackerone-mcp/server.py` (2026-10-21): H1
    removed the public `hacktivity_items` GraphQL query, so `search_disclosed_reports`
    returns `{"unsupported": true, "use_instead": "mcp__rag__rag_search"}` — it is not
    a usable live signal. Scout instead queries the already-built local corpus:
    `rag_search(query="<program> disclosed report", source="bbd", k=8)` (619 indexed
    bugbountydaily writeups) as a proxy — fewer/older local hits for this program name
    scores higher (less publicly written about = plausibly less picked-over; weaker
    signal than live H1 data, explicitly named as an approximation, not ground truth).
    Combined with `get_program_stats`' `resolved_report_count` (low count = fewer
    resolved reports to date, same direction) and `launched_at` (newer program =
    less time to get picked over).
  - **Ledger adjustment:** for each vuln class the operator cares about, if Ledger
    shows a `rejected` record against this exact program for that class, apply a
    down-weight (not exclusion, per A4) to that class's contribution — this only
    affects the *hypothesis* ranking downstream (G3), not the program's overall score.
- **Output:** a ranked table (program, combined score, payout sub-score, under-scanned
  sub-score, any ledger flags) printed to stdout and optionally written to
  `amaterasu/scout/last_rank.json` for the Hypothesis layer to consume.

### LLM output contract (applies to both Hypothesis roles)

Standardized across this doc, matching the repo's existing discipline
(`dispatch.extract_json()`, the perceive-think-act-loop doc's `Decision` dataclass):
every LLM call in this layer asks for a fenced ```json``` block matching a fixed
schema, parsed and validated in code — never consumed as free text.

```python
@dataclass
class Hypothesis:
    vuln_class: str       # output of vuln_catalog.normalize_vuln_class(raw,
                           # elog=..., caller="hypothesis") — lower-cased, alias-
                           # collapsed; an unrecognized token passes through as-is
                           # (function's own behavior) and is logged, not dropped
    target_hint: str       # the apex/host/path the hypothesis is about
    rationale: str         # one line — why, for telemetry/operator review
    confidence: float      # 0..1
    source: str            # "broad" | "specific" — which role produced it
```

A reply that doesn't parse to this schema is **not an error** — it's recorded as
zero hypotheses for that role, same posture as `dispatch.extract_json()` returning
`None` and the perceive-think-act loop's "unparseable reply → stop" handling
elsewhere in the repo. `hypothesize.py` validates every field (confidence clamped to
[0,1], `vuln_class` passed through the normalizer) before writing
`hypothesis.json` — malformed input never reaches the Ledger or Scout unvalidated.

### Hypothesis layer (two new roles)

- **Where they run:** standalone, before `targets/<apex>/` exists — not wired into
  `agent/roles/` as hunt-loop roles, to keep them disjoint from `dispatch.py`'s
  in-hunt role roster (per non-goals). Modeled as a new small CLI,
  `python3 -m amaterasu.scout.hypothesize <program>`, that calls the two roles and
  writes `targets/<apex>/hypothesis.json` as a side-channel file the orchestrator can
  optionally read (see below) — it does not require a code change to
  `orchestrator.py`'s phase machine for v1 beyond one read of that file, if present.
- **Broad-hypothesis role:** reads the program's scope text (`00-scope.md`-equivalent
  / the H1 policy via MCP) and, if a prior apex run exists, its `state.json`
  (completed hosts, prior candidate classes) and Ledger history for that program.
  Produces 2–3 short theses like "mobile/API surface under `api.<program>.com` has no
  prior run", "scope added a new wildcard zone in the last policy update", "program
  has never had a disclosed report in the auth/SSO class". This is a judgment call
  (LLM), grounded only in text already available — no new browsing/probing capability.
- **Specific-hypothesis role:** reads a target host's fingerprint (if recon has
  already run once) or, for a cold-start apex, the stack signals visible from a
  single passive fetch (tech headers, `rag_search` against bugbountydaily +
  watchstack-cve for "this framework/version"). Produces a ranked class guess, e.g.
  "Spring Boot actuator exposure likely given X", citing the RAG hits it used.
- **Consumption contract (left to the builder to finalize, not decided here):**
  `hypothesis.json`'s shape should be simple enough that `orchestrator.py` needs at
  most an additive, optional read (e.g. "if `targets/<apex>/hypothesis.json` exists,
  log its contents into the triage/battery prompt context as a hint, same channel
  `strategist.py` already uses for prior-run briefing") — this must be coordinated
  with amaterasu-98's tracks since it is the one place this design touches
  orchestrator-adjacent code; if that coordination reveals a conflict, the fallback
  is: hypothesis output stays a human-readable file the operator pastes into the
  `--phases`/manual invocation themselves, zero orchestrator changes at all.

## What's left to the builder

- Exact Scout scoring weights and normalization (starting point: 50/50 payout vs.
  under-scanned, tune after real data).
- Whether `hackerone` MCP supports a program-discovery listing call or only
  lookup-by-name (verify against the live MCP before assuming `--discover` works).
- `hypothesis.json` schema and the exact orchestrator consumption point — gated on
  amaterasu-98's response (see header); if no response lands before this is planned,
  default to the zero-orchestrator-change fallback described above.
- Ledger record id scheme (proposed: `<apex>-<finding-slug>`) and whether `add`
  should be idempotent on that id or require explicit `update`.
- Whether Scout's "under-scanned" signal needs an explicit floor/ceiling so a
  brand-new program with zero disclosed reports (not necessarily "under-scanned",
  could just be new/small) doesn't always top the ranking by default.

## Verification

- Ledger: pure-code unit tests (add/update/list/stale, injected clock for staleness).
- Scout: unit tests with a fake `hackerone` MCP client (injected), asserting the
  ranking math and the Ledger down-weight behavior; no live MCP calls in the test
  suite.
- Hypothesis roles: `FakeProvider`-driven tests asserting the prompt assembly and
  that a malformed/empty LLM reply degrades to "no hypothesis" (never raises), mirrors
  `dispatch.extract_json()` returning `None` being a normal case elsewhere in the repo.
- Manual acceptance: run Scout against 2–3 real programs (read-only MCP calls),
  confirm ranking is sane by eye; run Hypothesis against one already-run apex
  (privy.io or snapchat.com) and confirm its theses are plausible given what's already
  known about those targets from their `HISTORY.md`/`ATTEMPTS.md`.
