# Orchestrator + Arsenal Remediation Batch — Design

**Date:** 2026-06-29
**Status:** approved (brainstorming) → next: implementation plan

## 1. Problem

The 2026-06-29 sessions (Arsenal value extraction, firewall-path fix, coherence
fixes, egress threading) closed the big seams but surfaced a tail of six smaller,
independent gaps. This spec batches them into one remediation, each an isolated,
independently-testable unit. Scope was deliberately bounded: pure ops (live egress
verification) is excluded — it is a runbook, not a code change.

## 2. The six units

| § | Item | Nature | Phase |
|---|------|--------|-------|
| §1 | #2 recon egress gate | orchestrator correctness | 1 (offline) |
| §2 | #5 scaled, always-ranked hunt budget | orchestrator correctness | 1 (offline) |
| §3 | #4 Burp preflight message split | preflight clarity | 1 (offline) |
| §4 | #3 legacy-tool triage (surface 5 / prune 7) | catalog hygiene | 1 (offline) |
| §5 | #6 doctor binary-resolution + image tools | catalog + tooling | 1 (doctor) / 2 (image build) |
| §6 | #7 lint carries | hygiene | 1 (offline) |

Phase 1 = offline, fully unit-testable. Phase 2 = the §5 Dockerfile additions,
whose acceptance is a docker build (live-gated, like the egress live checks).

## 3. Design

### §1 — Recon egress gate (#2)

`agent/recon.py:discover` dispatches subfinder/etc. via `runner_fn` with no
egress check. The VPN-readiness gate exists only before `fingerprint`
(`orchestrator.py:188`), so recon fires tools even when the egress pool is down.
Fail-closed at the firewall (no leak) but inconsistent and silent.

**Change:** in `orchestrator.py`, before the recon dispatch (`if "recon" in
phases:`), apply the same guard used for fingerprint: when `egress != "off" and
not vpn_check_fn()`, skip recon and print a clear "egress down — bring the pool up
with arsenal/docker/egress-up.sh (recon skipped, no bare-IP dispatch)" message.
Do NOT mark hosts failed (there are none yet); just skip the phase.

**Tests** (`agent/tests/test_orchestrator*.py` or the egress test file): with a
`vpn_check_fn` stub returning False and `egress="proxy"`, recon is skipped and no
host is added; with it returning True (or `egress="off"`), recon runs as today.

### §2 — Scaled, always-ranked hunt budget (#5)

Today the hunt worklist is rank-ordered only when `rank` ∈ `--phases`
(`orchestrator.py:308`), and the cap is a flat `max_hunts` default 8 regardless of
program size. So a no-rank run spends budget on an unordered list, and a 50-host
program is still capped at 8.

**Change A — always-ranked worklist.** Order the hunt worklist by deterministic
score (descending) immediately before the budget loop (`orchestrator.py:322`),
independent of whether the `rank` phase ran. Reuse the existing `rank_surface`
ordering (or its score key) so the cap always spends on the best-first items.
CVE seeds keep their front-of-list precedence.

**Change B — program-scaled budget.** In `agent/config.py` add
`HUNT_PER_HOST = 2` and `HUNT_BUDGET_CAP = 40`. In `orchestrator.py`, compute the
effective budget once, after recon establishes `live_hosts`:

```
effective = args_max_hunts if args_max_hunts is not None \
            else max(MAX_HUNTS, min(HUNT_BUDGET_CAP, ceil(live_hosts * HUNT_PER_HOST)))
```

Make `--max-hunts` default `None` (sentinel) so an explicit `--max-hunts N` is
honored verbatim while an unset value triggers the scaled computation. Thread
`effective` into the existing `hunts >= max_hunts` cap.

**Tests:** budget = MAX_HUNTS floor for few hosts; scales with `live_hosts *
HUNT_PER_HOST`; clamps at `HUNT_BUDGET_CAP`; an explicit `--max-hunts` overrides
the computation; the worklist is score-ordered before the cap even with `rank`
absent from phases. Factor the budget math into a pure helper
`compute_hunt_budget(explicit, live_hosts) -> int` for direct unit testing.

### §3 — Burp preflight message split (#4)

`agent/preflight.py:32` `_burp_usable` returns `bool(BURP_MCP_JAR) and probe(url)`
— a missing jar and an unreachable endpoint both surface as the same generic
"Burp MCP not reachable", which is misleading when Burp is actually up.

**Change:** distinguish the two failure causes and emit a precise message:
- `BURP_MCP_JAR` unset → "Burp MCP jar not configured: set BURP_MCP_JAR (the
  `java -jar ${BURP_MCP_JAR}` bridge cannot start without it)."
- jar set but endpoint down → "Burp MCP endpoint unreachable at <url>."

Keep the existing `--burp require|auto|off` control flow and the abort/warn
behaviour; only the diagnostic string becomes cause-specific. Factor a pure
`burp_status(jar_set: bool, endpoint_up: bool) -> str` returning one of
`"ok" | "no_jar" | "unreachable"` so the message selection is unit-tested without
a live endpoint.

**Tests:** the three `burp_status` cases; the abort/warn paths quote the matching
message.

### §4 — Legacy-tool triage: surface 5, prune 7 (#3)

All 12 `LEGACY_UNSURFACED` cbb-script tools have backing scripts in
`dependencies/`, so the choice is surface-vs-prune, not dead-link cleanup.

**Surface 5** (append a `## Probe (A3 runner)` block — append-only, like the prior
4 probes — and they drop out of the allowlist):

| Tool | Home skill (`arsenal/skills/…`) |
|------|------|
| `h1-idor-scanner` | `idor-hunting` |
| `h1-oauth-tester` | `oauth-saml-sso` |
| `h1-race` | `race-condition` |
| `zero-day-fuzzer` | `rce-injection` |
| `multipart-mutator` | `parameter-pollution` |

Each block names the exact `runner run <tool> --target … --egress <tier>` command
and a one-line what/when sourced from the tool-card. Active/aggressive ones use
`--egress direct`; passive ones `--egress proxy` (per the tool's `safety`).

**Prune 7** — delete these entries from `arsenal/tools.yaml` (redundant monolith
orchestrators that overlap amaterasu's deterministic phases; their scripts remain
in `dependencies/`, only the registry entries go): `recon-engine`, `vuln-scanner`,
`cve-scan`, `secrets-hunter`, `cicd-scanner`, `scope-aggregator`,
`spray-orchestrator`. Pre-checked (this spec's authoring): all 7 are referenced
nowhere in skills/roles/commands/agents/tool_playbook — safe to remove.

**Allowlist retirement.** After surfacing 5 and pruning 7, no un-surfaced
cbb-script tool remains, so **delete `LEGACY_UNSURFACED`** from
`arsenal/tests/test_arsenal_probes.py` and simplify `test_every_cbb_probe_named_in_a_skill`
to assert *every* cbb-script tool is skill-named — the guard's intended end state.

**Tests:** 5 new probe-pointer asserts; the drift-guard passes with no allowlist;
`test_registry.py` stays green after the 7 deletions.

### §5 — Doctor binary-resolution + image tools (#6)

**Doctor fix (Phase 1, offline).** `doctor()` (`arsenal/runner.py:177`) runs
`docker exec <ctr> which <tool['name']>`. For tools whose registry `name` differs
from the binary (e.g. `httpx-fp`, whose `invoke` runs `httpx`), this is a false
"missing". Fix: resolve the real binary as the first executable token of the
tool's `invoke` string (the command word after any interpreter), and `which`
that. Factor a pure `tool_binary(tool: dict) -> str` (e.g. `httpx-fp` → `httpx`,
`response-differ` → `python3`) and unit-test it. `doctor` then checks
`tool_binary(t)`.

**Image additions (Phase 2, live-gated).** Whatever is *genuinely* missing after
the doctor fix gets Dockerfile installs in `arsenal/docker/Dockerfile` for the
useful, installable tools: `arjun`, `jwt_tool`, `dnsreaper`, `byp4xx`,
`cloud_enum`, `linkfinder`, `fuxploider` (pip / go / git clone per tool, matching
the existing leaklens/metasploit install idiom). Acceptance: a successful image
build + `doctor` reporting them present. This is the only non-offline unit.

**Tests:** `tool_binary` unit cases (name==binary, name≠binary, cbb-script→python3).
The image build is the Phase-2 live gate (no unit test).

### §6 — Lint carries (#7)

Three cosmetic fixes carried from the coherence-fixes final review:
- `arsenal/tests/test_arsenal_probes.py` — hoist the mid-file `from
  amaterasu.arsenal.registry …` / `from amaterasu.rag.config …` imports to the top
  of the file (clears PEP8 E402).
- `arsenal/runner.py` `_import_root()` — replace the bare `COMPOSE_FILE.parents[3]`
  with a derivation that asserts the resolved dir is the import root (e.g. assert
  the repo dir name, or derive from the package `__file__`), so a future path-depth
  change fails loudly instead of silently returning a wrong mount.
- `arsenal/tests/test_egress_wrapper.py` — move the `SCAN_CONTAINER` import from the
  test-function body to module top.

**Tests:** full suite stays green; no behaviour change.

## 4. Interfaces touched

| Unit | Files |
|------|-------|
| §1 | `agent/orchestrator.py`; orchestrator/egress test |
| §2 | `agent/orchestrator.py`, `agent/config.py`; orchestrator test |
| §3 | `agent/preflight.py`; `agent/tests/test_preflight*.py` (create if absent) |
| §4 | 5× `arsenal/skills/<skill>/SKILL.md`, `arsenal/tools.yaml`, `arsenal/tests/test_arsenal_probes.py` |
| §5 | `arsenal/runner.py`, `arsenal/docker/Dockerfile`; `arsenal/tests/test_runner*.py` |
| §6 | `arsenal/tests/test_arsenal_probes.py`, `arsenal/runner.py`, `arsenal/tests/test_egress_wrapper.py` |

## 5. Testing & acceptance

- **Phase 1 (offline):** full suite green (`arsenal/tests rag/tests agent/tests
  plugin/tests`); new pure helpers (`compute_hunt_budget`, `burp_status`,
  `tool_binary`) unit-tested; drift-guard green with no allowlist; registry valid
  after the 7 prunes; RAG re-ingest after the §4 skill edits.
- **Phase 2 (live gate):** `amaterasu-arsenal:latest` rebuilds with the 7 tool
  installs; `runner doctor` reports them present and no longer false-flags
  `httpx-fp`.

## 6. Risks & invariants

- **Append-only** on the 5 home skills (the ENRICH guard asserts a pre-existing
  marker survives).
- **Fail-closed egress preserved** — §1 only *adds* a skip-when-down gate; it never
  loosens dispatch.
- **No behaviour change in §6** (pure hygiene).
- **§2 default change** (`--max-hunts` → `None` sentinel) must keep an explicit
  `--max-hunts N` honored verbatim; the scaled path triggers only when unset.
- **§4 prune** removes only registry entries (scripts stay); confirmed unreferenced.
- Phase-2 image build can't be verified offline; it is the only live-gated unit.

## 7. Out of scope

- Live egress 3b verification (Proton key + docker) — pure ops, separate runbook.
- Any rework of the phase machine, scope gate, consult budget, or provider layer.
- Re-homing the surfaced probes into `TOOL_EFFECTIVENESS`/`VULN_CLASS_TOOLS`
  (skill-text reachability remains the single mechanism, per the prior spec).
