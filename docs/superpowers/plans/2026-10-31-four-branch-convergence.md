# Four-Branch Convergence Plan (2026-10-31)

Master plan that supersedes the open task lists of the four in-flight ship-run
branches. It exists because four parallel runs each hit their fix-loop cap and
were adjudicated in isolation; a fresh opus audit of each branch (design spec ×
plan × actual code) found that three of the four shipped machinery that is
net-negative or unreachable as merged, and that two of the per-branch
adjudications were themselves wrong.

**Each branch's audit document is the authoritative detail.** This file owns only
the cross-branch rulings, the order, and the global constraints. An implementer
MUST read its own audit document in full before writing code:

| Branch | Worktree | Audit document |
|---|---|---|
| `feat/slice0-battery-preconditions` | `.claude/worktrees/slice0/amaterasu` | `<SCRATCH>/redesign-slice0.md` |
| `feat/request-corpus-pipeline` | `.claude/worktrees/corpus/amaterasu` | `<SCRATCH>/redesign-corpus.md` |
| `feat/tui-home-screen` | `.claude/worktrees/tuihome/amaterasu` | `<SCRATCH>/redesign-tuihome.md` |
| `fix/mcp-import-rooting` | `.claude/worktrees/mcproot/amaterasu` | `<SCRATCH>/redesign-mcproot.md` |

`<SCRATCH>` =
`/tmp/claude-1000/-home-lucas-projects-bug-bounty-amaterasu/eeb8fefc-acb9-4c59-9bf8-03290886100b/scratchpad`

---

## Cross-branch rulings (these override the per-branch plans)

**C1 — `slice0` is a direct ancestor of `corpus` (21 of its 44 commits).** The
corpus→battery seam does NOT span two unmerged branches, contrary to both plans.
Consequence: the two P0 oracle defects live in `slice0` and are inherited by
`corpus`. They get fixed ONCE, in `slice0`, and `corpus` rebases onto
`feat/slice0-battery-preconditions` (not onto `main`) to inherit them. Fixing
them twice, or fixing them on `corpus`, is forbidden.

**C2 — the oracle P0s are the highest-priority correctness work in the whole
set.** `slice0` shipped a judgeability gate and a reflection-breakout tightening
that the spec called "preconditions for not making things worse", and as merged
they do the opposite: the gate refuses reflected XSS on 404/410 and on any 2xx
whose `<h1>`/`<title>` contains `access denied` or `404`, and `_DANGEROUS`
promotes the two most common *benign* reflection contexts to `strong`. That
verdict is injected as EVIDENCE into the 7-Question Gate. `corpus` then scales
both defects from ~24 scenarios/host to thousands. Nothing else in this plan
matters if these stand.

**C3 — `corpus`'s ROE defects are merge-blocking and must be fixed before any
run touches a real program.** Today the branch would fire ~62,500 requests/host
at >100 rps from a hardcoded `fuzz_ok=True` with a once-per-process pacer
acquire, leave `gau`/`katana`/`waybackurls` unpaced entirely (and `katana -jc
-d 2` is an active crawler), and re-fire the whole harvest on every resume. This
violates the rules of engagement in CLAUDE.md's Safety section. The branch is
unmerged, so nothing is live — but no live run may use this worktree until R1–R3
land.

**C4 — `corpus` can erase its own product.** `corpus_probe.py:287` calls
`is_waf_block_response(body)` with no status gate, and that helper is a bare
substring search for `cloudflare`/`akamai`/`blocked by`. Any live 200 carrying a
Cloudflare beacon or a `/cdn-cgi/` script is marked dead and deleted from the
corpus. On the most common target shape this deletes ~100% of the corpus and
then fires a dead-corpus alarm. Treat as P0 alongside C2.

**C5 — the `tuihome` confirm-time TOCTOU is a real third-party-impact bug that
no review round caught, and it is not in the branch's own Task 8.** The
"already running" refusal is evaluated at card-open and never re-read at confirm,
and `runlock.write` overwrites unconditionally with no refuse-on-lock branch in
the orchestrator — so the TUI check is the only thing preventing two concurrent
orchestrators against one apex: doubled outbound attack traffic at a third party
plus two writers on `state.json`. The fix spans the TUI and the orchestrator and
is assigned to the `tuihome` implementer.

**C6 — three per-branch adjudications were wrong; the audits override them.**
- `tuihome` Task 8 ruling 2 is 4× under-scoped: `Path.exists()` propagates
  `PermissionError`, so `scan_never_run:155`, `has_run_history:134`,
  `telemetry.parse_events:256` (via `scan_targets:102`) and `runlock.read:25`
  each crash `_rescan`/`_activate` on a root-owned target dir — the routine state
  the ruling itself names (arsenal tools write as root). The ruling fixes one
  site and wrongly asserts `scan_targets` is safe. Fix the whole class.
- `tuihome` Task 8 ruling 4 is worse than stated: the prefix rule also reads
  `juice-shop-staging.acme.com` as sandbox and hands it `--egress off`. The fix
  is an `ipaddress.is_loopback` allowlist, not a repaired prefix rule.
- `mcproot` Task 12 blocking 2 is valid but mis-attributed, and its ruled fix is
  a literal no-op (initial and respawn already share `_env_fn`). The real defect
  is pre-existing on `main`: `_make_provider` (`orchestrator.py:4312`) builds the
  MCP pool before `run()` exports `AMATERASU_APEX_DIR`/`RUN_ID`/`EVENTS_FILE`
  (`:1570-1577`), so `mcp__memory__recall` returns `[]` and `mcp__replay__*` has
  no named identity for an entire run. Fix = lazy pool fill. This is the only
  item on `mcproot` that is on the critical path to finding bugs.

**C7 — `mcproot` does not deliver its headline claim, and that is accepted.** The
autonomous path was never broken (every launcher already sets cwd to the import
root). The interactive path is now gated on an `export AMATERASU_IMPORT_ROOT=…`
that nothing in the repo performs, so a fresh clone still has 5 dead python MCP
servers with a nicer error. Ruling: replace the env-var contract with the
self-rooting `agent/mcp/launch.py` shim the audit specifies (relative, no env
var, no absolute path, correct from any cwd) — this also closes the
stale-cross-checkout-root hazard the env-var design newly creates with four
worktrees in flight, which fails as a wrong-code success rather than a loud
`ModuleNotFoundError`. Keep the branch's real win: it *narrows* agent tool reach
(`capabilities` removed from both tracked registries and pinned), which the live
7-server failure in this session independently proved was a genuine CRITICAL —
`capabilities` sits in `main`'s `.mcp.json` and would go live the moment rooting
worked.

**C8 — every KILL in the four audits is approved.** Do not wire dead code to
"use it up": `motion.breathe`, `motion.reveal_rows`, `count_battery_escalations`,
`corpus`'s capture-only path (R8), plus `corpus`'s K1 (no `--dast`/nuclei sweep,
no shodan ingest, no lead tiers on this branch) and K2 (do not raise
`BATTERY_SCENARIO_BUDGET` or the executor cap). Deleting unreachable code is the
deliverable, per CLAUDE.md's own dead-capability rule.

**C9 — gold-plating is out of scope for this convergence.** `corpus` G1–G4 and
the deduped telemetry remainders are deferred unless an implementer finishes its
REQUIRED list early; G1 (`Pacer.wrap` buckets by URL host) is the single
exception, because it is ten minutes and sits on the ROE path.

---

## Waves

Two implementers at most run concurrently. Three or more concurrent pytest
suites have OOM'd this machine (torch per xdist worker); every implementer runs
tests serially with `-p no:xdist` and never `-n auto`.

### Wave A (parallel)
- **A1 — `slice0`**: audit tasks T1, T2 (P0, merge-blocking), T5, T3, T6, T8, T9;
  T7 is a KILL; T4 defers to plan 2; T11 rebase onto `main` (clean, verified).
  T10's whole-branch review is handled by this plan's Stage 4 instead.
- **A2 — `tuihome`**: audit tasks 1–7 and 10 (1 = the C5 TOCTOU, 2–5 = the
  re-scoped Task 8 survivors, 6 = the freezing brief, 7 = remaining minors),
  tasks 8–9 are KILL/decide. Task 11's review → Stage 4.

### Wave B (parallel, after Wave A)
- **B1 — `corpus`**: rebase onto `feat/slice0-battery-preconditions` FIRST (per
  C1), then R1–R9 in that order; R1–R3 are the ROE criticals, R4 includes the C4
  self-erasure, R6 is flagged highest-expected-impact, R8 is a deletion. G1 only.
- **B2 — `mcproot`**: audit tasks 0–6 (1 = the C6 lazy pool fill, 2 = the C7
  launcher shim, 3–6 = Step 0 prose, `import_root()` self-validation, remedy
  registry relocation, docs).

### Stage 4 — two final opus reviews, over all four branches at once
- **Bug-bounty-hunter lens**: does the converged result find and CONFIRM more
  real, in-scope, demonstrably exploitable bugs than `main` does today? Per
  capability: who calls it in a real `orchestrator.run()`, and what paid bug class
  does it newly reach? Kill anything that cannot answer both.
- **Pentester / ROE lens**: scope gate fail-closed at every hop, rate ceiling
  binding on every send path with no bypass, no writes/flood/DoS, no
  unauthorized traffic from a UI keypress, no PII in the corpus, no widened
  autonomous tool reach.

### Stage 5 — one correction round
Findings from Stage 4 only. No new features. Then merge, in this order:
`slice0` → `corpus` → `tuihome` → `mcproot`, each rebased on the previous, with
the full suite green before each merge. `orchestrator.py` is touched by all four
— expect to resolve it at merge time, never by editing another worktree.

---

## Global constraints for every implementer

1. Work ONLY inside your assigned worktree. Never `cd` to the main checkout or
   to a sibling worktree, never edit another branch's files, never merge.
2. TDD: the failing test first, run it, confirm it fails for the stated reason,
   then implement. A fix without a test that goes red when the fix is reverted is
   not done.
3. Tests serially only: `python3 -m pytest <paths> -q -p no:xdist`. Never
   `-n auto`. Run from INSIDE the repo (`conftest.py` roots imports).
4. Commit by explicit path, never `git add -A` — these worktrees hold untracked
   scratch and eval output.
5. Deterministic code wherever possible (CLAUDE.md). Do not add an LLM call.
6. Never send network traffic: no harvest, no probe, no `ffuf`, no orchestrator
   run against a real host. `--mock` against a scratch scope dir only.
7. If an audit task turns out to be wrong when you reach the code, STOP that task,
   write what you found and why in the branch's plan doc, and move to the next —
   do not improvise a redesign.

---

## Stage 6 — executed 2026-11-04

Merged in the planned order, each rebased on the previous (`mcproot` merged, see
below), with the full suite run serially (`-n0`) before each merge:

| # | Branch | Suite | Invariants re-proven |
|---|---|---|---|
| 0 | D10 cherry-pick (`capabilities` deletion, `d64e3fe`) onto `main` | 3624 / 0 | `capabilities` absent from both tracked registries |
| 1 | `feat/slice0-battery-preconditions` | 3718 / 0 | 33 pacer / probe_many / WAF-signature / judgeability / breakout / scenario-budget |
| 2 | `feat/request-corpus-pipeline` | 3966 / 0 | 215 pacer / content-discovery gate / wave wall / path-tier reserve |
| 3 | `feat/tui-home-screen` | 4237 / 0 | 224 runlock TOCTOU / egress-from-`program.txt` / unreadable-state brief |
| 4 | `fix/mcp-import-rooting` | 4362 / 0 | launch path, live (below) |

**`mcproot` was merged, not rebased.** Its 36 commits repeatedly undo each other
on the two MCP registries (add rooting → delete `.mcp.json` as derived → restore
it tracked → drop `capabilities`), so a rebase demands a hand resolution at each
intermediate state of a security tool's registry. The merge resolves once,
against the final state — and both resolved registries were diffed against the
branch tip and are byte-identical to it. Only the single `memory` entry
conflicted, in both files, because D10's cherry-pick had touched the adjacent
lines.

**D9 launch path, proven live** (not just by test): all four shimmed servers
(`rag`, `arsenal`, `replay`, `memory`) start with no import error under
`env -u AMATERASU_IMPORT_ROOT -u PYTHONPATH`, from the repo dir, from the parent
import root, and from `/`.

**Two items landed on `main` outside the four branches:**
- `feat(provider)`: every default DeepSeek tier → `deepseek-flash`, and the price
  table corrected to the official peak rates (pro output had been under-charged
  9.4x, so every prior cost report read low). Pro is opt-in only. Verified live
  against `GET /models` + the pricing page.
- `test(orchestrator)`: `test_main_real_path_wires_event_log_into_provider` was a
  load-dependent flake — its "real"-provider run reaches `explore_bot` →
  `perceive_think_act._act` → `time.sleep(jitter_fn())` on the real clock
  (3.2s–52.6s measured, against `pytest.ini`'s `timeout = 60`). The phase is now
  excluded from that test's phase list, same remedy as its existing
  `battery=False`. 1.7s, stable.

Deferred sets (Stage-5 D1) stay recorded in each branch's own plan doc; nothing
from them was silently dropped.
