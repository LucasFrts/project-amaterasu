# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

**amaterasu** — an impact-first bug-bounty hunting agent. It fuses a workspace of
offensive tooling into one pipeline: a local RAG knowledge base grounds every
decision, an offensive arsenal runs behind a deterministic scope gate, and a
multi-agent hunt loop prioritizes demonstrable impact (RCE → context-CVE →
zero-day) and kills weak findings fast.

Runs two ways from the same asset set:
- **Autonomous CLI** — `python3 -m amaterasu.agent.orchestrator <apex> --scope <dir>`
- **Interactive Claude Code plugin** — `./install.sh`, then `/amaterasu-hunt`

## CRITICAL: Package Rooting

This repo is the Python package `amaterasu`. Every module is imported as
`amaterasu.<sub>` (e.g. `amaterasu.agent.orchestrator`, `amaterasu.rag.build`).
The repo dir itself is the package; its **parent** is the import root, so the
checkout directory must be named `amaterasu` (clone with
`git clone <url> amaterasu` if needed). The parent is resolved **relatively** —
never via a hardcoded path — so a clone works anywhere:

- **pytest** runs from INSIDE this repo (`cd amaterasu && python3 -m pytest agent/tests`).
  `conftest.py` at the repo root puts the parent on `sys.path` automatically — no
  `PYTHONPATH` prefix needed. (You may still run from the parent: `python3 -m pytest amaterasu/agent/tests`.)
- **`python3 -m amaterasu.…` runtime commands** still run from the PARENT dir (the
  import root). `install.sh` reflects this (`REPO_ROOT` = parent, `PLUGIN_DIR` =
  `REPO_ROOT/amaterasu`).

**Interactive Claude Code session (`.mcp.json`'s python servers):** these are
spawned by Claude Code itself, before any amaterasu code runs. Both tracked
registries (`.mcp.json` and `agent/mcp/amaterasu-mcp.json`) route every
amaterasu-importing python server (`rag`, `arsenal`, `replay`, `memory`)
through `agent/mcp/launch.py`, a self-rooting shim: `["agent/mcp/launch.py",
"amaterasu.<dotted.module>"]`, no `env` block, no `${AMATERASU_IMPORT_ROOT}`
token anywhere. `launch.py` derives the import root from its OWN `__file__`
(same shape as `agent/mcp/rooting.py`'s `import_root()`) and inserts it onto
`sys.path` before running the target module — no env var to export, nothing
for an operator to do. `hackerone` imports no amaterasu code at all, so it
needs neither the shim nor a token — a bare repo-relative script path
resolves directly. The one thing this relies on: the spawning process' **cwd
must be the repo root** for the relative `agent/mcp/launch.py` path to
resolve. Confirmed for Claude Code by binary-string analysis of the
installed `claude` CLI itself (the log lines "stdio MCP server(s) spawned in
the launch directory" / "re-dialled under the new project root after
set_cwd" — a project `.mcp.json`'s stdio servers spawn with cwd = the
directory `claude` was launched from, i.e. the repo root, per this file's
own convention of `cd`-ing into the repo first); `McpBridge`/`McpStdioSession`
(the autonomous/DeepSeek-bridge path) give every spawned child that same
cwd explicitly (`McpBridge._spawn_cwd`, computed from `import_root()`,
immune to whatever `AMATERASU_IMPORT_ROOT` happens to be sitting in the
inherited env). Full premise write-up: the 2026-10-31 round-2 note in
`docs/superpowers/plans/2026-10-24-mcp-import-rooting.md`.

A stale `AMATERASU_IMPORT_ROOT` left in a shell profile from a DIFFERENT
checkout (e.g. another git worktree of this same repo) can no longer steer
either path anywhere: the interactive registries don't read that variable
at all any more, and the autonomous path's `ensure_import_root_env` has
always overwritten it unconditionally before resolving anything. Both
`rooting.import_root()` and `launch.py`'s own duplicated `import_root()`
additionally self-validate the checkout directory name and raise a named
`RuntimeError` if it's wrong, rather than silently returning a dead or
wrong-code root.

**Registry-identity invariant:** the repo-root `.mcp.json` and
`agent/mcp/amaterasu-mcp.json` must always carry byte-identical
`mcpServers` content, token-for-token (`agent/tests/test_mcp_registry_rooting.py::
test_root_mcp_json_matches_tracked_registry_with_no_substitution` pins
this) — one is what an interactive Claude Code session reads, the other is
what the DeepSeek bridge resolves for the autonomous path; they must never
drift into two different server lists.

Secrets/config live in a gitignored `.env` at the repo root (copy `.env.example`).
`DEEPSEEK_API_KEY` is read from there automatically — do not export it in your shell
profile.

## Commands

```bash
# tests — from INSIDE the repo (conftest.py roots imports; no PYTHONPATH):
python3 -m pytest agent/tests                    # agent spine tests
python3 -m pytest {agent,arsenal,rag,plugin}/tests   # full suite
python3 -m pytest agent/tests/test_consult.py -k consult_budget  # single test

# autonomous hunt — from the PARENT dir (import root):
python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir> \
    [--phases recon,fingerprint,triage,hunt] [--burp auto|require|off] [--mock] [--model X]
# Provider: the default is `hybrid` (ollama CHEAP tier -> DeepSeek bulk/fallback ->
# Opus senior). DeepSeek is still required (fallback + non-CHEAP phases). Put the key
# in .env (gitignored):
#   cp .env.example .env   # then edit DEEPSEEK_API_KEY=sk-...
# --provider deepseek = DeepSeek-only; --provider claude-code = legacy Claude path.

# RAG / arsenal
python3 -m amaterasu.rag.build query "blind ssrf to file read" --source arsenal --k 8
python3 -m amaterasu.rag.build ingest              # rebuild vector index
python3 -m amaterasu.arsenal.runner list           # curated tool catalog
python3 -m amaterasu.arsenal.runner doctor         # container + tool health

# eval harness (validate the pipeline finds known bugs — see eval/README.md)
python3 -m pytest eval/tests                        # Tier A: mock wiring gate ($0)
python3 -m amaterasu.eval.run_eval juice-shop --sha <sha>   # Tier B: real benchmark vs Juice Shop

# egress (REQUIRED before hunting — host runs NO VPN; egress layer is the only IP
# cover. Needs .env PROTONVPN_WIREGUARD_PRIVATE_KEY for the direct tier. Full
# prereqs + leak test: docs/egress-bringup.md)
./arsenal/docker/egress-up.sh                         # refresh VPNGate pool + bring up mesh (wired to repo-root .env)
python3 -m amaterasu.arsenal.runner run httpx --target https://x --egress proxy   # rotated recon
python3 -m amaterasu.arsenal.runner run sqlmap --target https://x --egress direct # trusted PoC (needs Proton key)
# --egress off = BARE real IP (debug only; refuses a real target without --i-know-this-leaks)
# POOL_SIZE in arsenal/egress/config.py MUST equal the egress-N service count in docker-compose.yml

# Scout (program ranking) + Ledger (cross-program findings tracking) — operator-facing,
# pure code except Scout's two Hypothesis LLM roles:
python3 -m amaterasu.scout.cli rank --programs <p1> <p2>    # rank HackerOne programs: payout x under-scanned x Ledger-rejection down-weight
python3 -m amaterasu.scout.cli apexes <program>             # list a program's candidate apexes
python3 -m amaterasu.scout.cli hypothesize <program> <apex> # seed a pre-run first-guess hypothesis
python3 -m amaterasu.ledger.cli add|update|list|stale       # track a finding confirmed -> submitted/paid/rejected/withdrawn

# plugin install (run from inside repo; assembles layout, prints /plugin commands)
./install.sh [--dry-run]                           # python3 -m amaterasu.plugin.assemble

python3 -m amaterasu.agent.tui <apex>  # live cockpit TUI (attach to a run)
```

`--mock` runs the whole pipeline offline with fakes — use it to verify pipeline
wiring without spending tokens or touching a network.

## Architecture

Built in layers (`B → B2 → B3 → C → A1 → A2 → A3 → A4`):

| Layer | Module | What it is |
|---|---|---|
| **B**  | `knowledge-base/bugbountydaily/` | 619 scraped writeups |
| **B2** | `knowledge-base/watchstack-cve/`  | 713 CRITICAL/HIGH 2024–2026 CVEs w/ PoC links |
| **B3** | `knowledge-base/technique-kb/`  | 45 swarm-built generic technique entries across 22 vuln classes (injection-point patterns, mutation-expandable payloads, typed success oracles) — tracked in git, hand/swarm-authored, not a scraped corpus like B/B2 |
| **C**  | `rag/` | local `bge-small` embeddings + ChromaDB + impact-first `rag_search` (MCP) |
| **A1** | `arsenal/manifest.yaml` | audit of 232 assets → 61 capability clusters |
| **A2** | `arsenal/skills/`, `skills/` | 66 materialized hunt skills, indexed into C |
| **A3** | `arsenal/runner.py` | scope-safe runner over 35 tools (Kali docker, fail-closed + confirm gates) |
| **A4a**| `agent/` | orchestrator spine over a two-level file blackboard + reasoning overlay (Strategist, two-tier memory, impact validation, stateful replay, deep crawl, copilot, active-exploration mini-bot) |
| **A4b**| `agent/mcp/` | MCP hands — Burp proxy + HackerOne intel + `rag_search` + `memory` + `replay` |
| **A4c**| `plugin/`, `.claude-plugin/` | installable Claude Code plugin + browser-use |

### The hunt pipeline (the heart of `agent/`)

```
scope ─▶ recon ─▶ fingerprint ─▶ rank ─▶ triage ─▶ battery ─▶ explore_bot ─▶ cve_analyst ─▶ hunt ─▶ auth_hunt ─▶ strix_exploit ─▶ validate ─▶ report
 code    code     deterministic  code   LLM+code   code       LLM            LLM           LLM      LLM+code    LLM (opt tool)   LLM+code    LLM
 gate                                                                                                                             (7-Q gate)
        └── reasoning overlay: Strategist + two-tier memory recall brief the hunter;
            impact validation injects authz-replay EVIDENCE into the 7-Q gate ──────────────┘
```
Canonical phase tokens (`config.py:PHASES`): `recon, fingerprint, triage, battery,
explore_bot, cve_analyst, hunt, auth_hunt, strix_exploit, validate, report`. (`rank` is
an internal deterministic step, not a `--phases` token.) `battery` is the deterministic,
zero-LLM pre-hunt exploit battery (seed templates for SSRF/open-redirect/CORS/host-header
etc., injected as 7-Q-gate evidence) — any harness that hardcodes a `--phases` list (not
just the orchestrator's own `--phases` default) must include it explicitly, or it silently
never runs (bit the eval harness this way 2026-10-19→2026-10-21, see
`eval/tests/test_run_eval_wiring.py`). `explore_bot` runs right after `battery` and before
`cve_analyst` — a cheap, qwen-driven active-exploration mini-bot (`agent/explore_bot.py`,
layered on `agent/perceive_think_act.py`'s generic capture/analyze/act loop) that wanders
a few screens then attempts one create→view→edit flow, hunting business-logic abuse a
deterministic scanner wouldn't notice; its output is purely advisory (low-confidence
`suspected` entries + normally-shaped `surface` entries), never auto-confirmed. All
default-on as of 2026-10-18 — `strix_exploit` used to
be an opt-in-only token (`OPTIONAL_PHASES`); it's now a default phase because its own
gating (only fires once a candidate/hypothesis exists, never loose on raw scope; its
findings land as scope-audited hypotheses, never auto-confirmed) was already enough of a
safety net. `OPTIONAL_PHASES` is now an empty list, kept only as a landing spot for a
future phase that genuinely needs to stay opt-in.

- `orchestrator.py` — the phase machine + CLI. **All external deps are
  injectable** (provider, blackboard, scope) — this is why `--mock` works and
  why tests are deterministic. Phase machine is resumable.
- `blackboard.py` — agents never chat freely; they communicate through a
  two-level file blackboard. No runaway loops, no token burn.
- `scope_gate.py` — anchored-suffix matcher, **fail-closed** (no scope file =
  everything denied). Enforced pre-dispatch AND post-PoC (a finding whose PoC
  touched an out-of-scope host, incl. via a `Host:` header, is not promoted).
- `dispatch.py` (`run_agent`) — spawns a specialized hunt agent (persona +
  matching skill + tool + MCP) seeded with a triage signal.
- `triage.py` / `fingerprint.py` — deterministic tech→vuln-class signals +
  a fast analyst; produces ranked `suspected` classes. Does NOT confirm.
- `consult.py` — the senior-consult layer (`MODEL_HEAVY` tier). Read-only specialist that
  **advises only** (never sends attack traffic, never confirms). Budget-bounded.
- **Reasoning overlay** (all merged, zero new auto-LLM phases):
  - `strategist.py` / `strategist_effects.py` / `pivots.py` — turn weak signals into
    ranked next moves + pivots that brief the hunter before it spends a hunt.
  - `mcp/memory_mcp_server.py` + `MemoryWriter`/recall — two-tier memory; the
    retrieval-first hunter recalls prior findings/dead-ends so solved surface isn't
    relitigated.
  - `impact_validation.py` — deterministic own/cross/unauth authz replay, injected as
    EVIDENCE into the 7-Q gate (the gate still owns promote).
  - `replay.py` + `mcp/replay_mcp_server.py` — stateful capture/replay harness (authz +
    race); `auth_hunt.py` — the authenticated hunt phase that drives it.
  - `crawl.py` — deep authenticated endpoint harvest into the worklist.
  - `perceive_think_act.py` / `explore_bot.py` — the active-exploration mini-bot behind
    the `explore_bot` phase. `perceive_think_act.run_loop()` is the generic capture
    (browser snapshot) → analyze (one LLM `Decision`) → act (scope/jitter/rate-gated
    browser action) primitive, fail-safe throughout; `explore_bot.explore_host()` layers
    a wander-then-one-create→view→edit-flow goal on top of it and writes purely advisory
    surface/suspected entries to the blackboard.
  - `copilot.py` / `copilot_control.py` — shared-drive interactive control over a run.
  - `payload_forge.py` + `payload_mutate.py` + `payload_gate.py` — proactive payload
    craft: for a lead in `PAYLOAD_CLASSES` the `payload_smith` role forges base
    payloads (LLM, RAG-grounded), deterministic code expands encoding variants,
    drops destructive ones, ranks/caps to 6, caches per `(host, class, tech_sig)`,
    and injects a TEST SCENARIOS block into the hunt body. `--payload-forge off`
    disables it; every failure path degrades to the unforged hunt.
  - Support: `browser.py`/`browser_backend.py`/`agent_browser.py`, `sector.py`,
    `telemetry.py`, `cost_report.py`, `egress_guard.py`, `session.py`, `credentials.py`,
    `preflight.py`, `vpn_check.py`, `verdict.py`, `diff.py`, `cve_match.py`.
- `provider.py` — `LLMProvider` Protocol. `ClaudeCodeProvider` shells out to the
  `claude` CLI; `FakeProvider` records calls for tests.
- `config.py` — per-phase model map. State lives in
  `targets/<apex>/<subdomain>/state.json` (atomic, resumable, auditable).

### Per-phase model selection (cost-optimized, in `config.py`)

Provider default is **hybrid** — the CHEAP tier runs on local ollama (mechanical
steps), everything else on DeepSeek, and the senior/report/validate phases on Opus
(via `--senior-provider`, default-on). An absent or unstable ollama degrades to
DeepSeek automatically (HybridProvider latches the local tier off after
`LOCAL_DEAD_CONSECUTIVE_CAP` consecutive failures and stays on DeepSeek for the rest
of the run). `--provider deepseek` pins DeepSeek-only. The per-phase map picks a tier;
the back-compat `MODEL_*` names now resolve to DeepSeek ids:
- `MODEL_CHEAP` → `DS_FLASH` + a `:cheap` tier marker (triage, report,
  no-signal/low-confidence hunt). The marker exists ONLY so `HybridProvider` can
  tell the local-Ollama-eligible tier from the bulk tier now that every tier runs
  on one model; `config.wire_model()` strips it at the single wire choke point and
  `llm_cost_usd` prices it as flash. Do not collapse it onto the bare id — that
  routes validate/consult/hunt to qwen3.5:2b too.
- `MODEL_MID` → `DS_FLASH` (cve_analyst, hunt on real leads, validate)
- `MODEL_HEAVY` → `DS_FLASH` run with thinking at max — used only via the senior
  consult, never as an auto phase model.
- `DS_PRO` (`deepseek-v4-pro`) is **opt-in only** (`--model deepseek-v4-pro`): it is
  4.4x the input / 3.3x the output price of flash, an OLDER model version
  (V4-Pro-0813 vs V4.1-Flash-1017), has no vision and a 5x lower concurrency
  limit. Verified live against `GET /models` + the official pricing page
  2026-11-04; `deepseek-v4-flash` is a retired legacy alias, canonicalized by
  `wire_model()`. Pricing in `config.LLM_PRICING_PER_1M` is the official PEAK
  rate (off-peak is exactly half), so cost telemetry never under-reports.
- `--model X` forces X on every phase (and the senior). `--provider claude-code`
  forces the legacy Claude path (the old opus/sonnet/haiku mapping).

### Senior consult layer

The hunt agent consults a senior tier (`MODEL_HEAVY` = DS_FLASH + max thinking under the default provider; opus under `--provider claude-code`) at key moments (`blocked`,
`strong_candidate` it can't close, `unknown_surface`, `needs_chaining`). Bounded
so it never undoes the savings: proportional budget `max(1, ceil(hosts/5))`
consults/run (`consult_budget`), 1 consult per lead, an evidence bar, a situation
cache. An impact-class candidate the validator rejects earns one forced consult
before discard. The Strategist reasoning loop and two-tier memory recall now brief
the hunter *before* the consult path, so many leads resolve without a senior call.

## Design Philosophy (respect this when editing)

**Deterministic code wherever possible** — scope, recon, rank, RAG retrieval,
report assembly are all code, not LLM judgment. An LLM is used ONLY where
judgment is genuinely required (hunt, validate, report). When adding behavior,
default to deterministic code; reach for an LLM phase only if judgment is
unavoidable. Keep external deps injectable so `--mock` and tests stay honest.

## Safety (three deterministic layers — never LLM judgment)

1. **Pre-dispatch scope gate** — no agent/tool touches an out-of-scope host (fail-closed).
2. **Rules of engagement** — every agent prompt is prefixed with scope + no
   destructive actions (no writes/deletes/spam/DoS).
3. **Post-PoC scope audit** — out-of-scope PoC is not promoted to confirmed.

Aggressive/exploit tools (sqlmap, metasploit) additionally require explicit
`--confirm`. Findings without a demonstrable, in-scope PoC are never reported.

**The MCP arsenal table is the real gate on what the hunt agent can fire, not
the `arsenal/tools.yaml` catalog's own `requires_confirmation` flag.**
`agent/mcp/arsenal_mcp_server.py`'s `EXPOSED` dict is a curated allowlist — a
tool not in it is simply unreachable from the hunt loop, regardless of what the
catalog says. `"aggressive": True` in that table adds a justification + audit
requirement but still auto-passes `confirm=True` (same as sqlmap) — it is only
safe for a tool whose arg-policy allowlist constrains it to read-only
enumeration (sqlmap, msf-check). A tool that performs a real write or a
flood/fuzz (`fuxploider`, `multipart-mutator`, `h1-race`, `zero-day-fuzzer`) is
deliberately left OUT of `EXPOSED` even though its catalog entry says
`requires_confirmation: false` — the catalog flag answers "does the runner
need `--confirm`", not "is this safe to let an autonomous agent fire
unsupervised", and conflating the two would open a writes/DoS hole the ROE
explicitly forbids. Those stay catalog-only, run by a human via
`arsenal/runner.py run <tool> --confirm` — same tier as `msfconsole` (full
exploit-payload execution), which is also deliberately absent from `EXPOSED`.
Before adding a new tool to `EXPOSED`, check its `avoid_when`/`what_for` text
in `tools.yaml` for "writes", "state change", "flood", or "DoS" language, not
just its `requires_confirmation` flag.

Those 4 human-run tools aren't just silently absent, though — they're
discoverable: `agent/playbooks/{fuxploider,multipart-mutator,h1-race,
zero-day-fuzzer}.md` document when/why to reach for each one and that its
`INVOKE` is `arsenal/runner.py run <tool> --confirm`, run by a human, never
self-dispatched. `fuxploider`/`multipart-mutator` are wired into
`tool_playbook.py`'s `VULN_CLASS_TOOLS["file-upload"]` and `h1-race` into
`["race-condition"]`, so their playbook text (suggestion only, never a tool
schema) surfaces in the hunt prompt on a matching lead — the agent reads "a
human should run X" as a next step, it cannot call X itself.
`zero-day-fuzzer` is class-agnostic (a last resort after every targeted
scanner comes up empty) so it stays documentation-only, not wired into any
one class's playbook list.

**Race-condition primitive (wired 2026-10-18, `197e6fe`):**
`agent/replay.py`'s `burst()`/`cross_burst()`/`_race_verdict()` are a fully
in-process, scope/egress-gated race-condition primitive. They are now wired into
the hunt loop: `orchestrator.py`'s auth_hunt phase (~line 2554) passes
`confirm=True` + a `_burst_fn` into `replay.sweep()`, so the cross-account
authz-replay sweep fires the bounded race burst (previously `sweep()` was called
bare, so `confirm` defaulted False and `burst_fn` None — the destructive gate
silently refused every POST/PUT/DELETE/PATCH and no burst ever ran). This is the
deterministic, no-external-tool race-condition path — preferred over `h1-race`.

**Known dead capabilities (flagged 2026-10-21, not yet wired):** found during a
wiring audit that swept `agent/*.py` for feature-complete modules (own real
`agent/tests/test_*.py`) with zero callers reachable from `orchestrator.py`'s
`run()`, the CLI, or MCP registration:
- `agent/xss_dom_oracle.py`'s `dom_marker_executed()` — a DOM-render XSS oracle
  for client-rendered SPAs, distinct from the server-body oracle
  (`xss_probe._executable_context`) that IS wired at `orchestrator.py:328`. Tested,
  never called outside its own test file — client-side/DOM XSS confirmation has
  no live path despite the implementation existing.
- `agent/burp_egress.py` (`strip_ip`, `is_public_ip`, `find_listener_pid`,
  `burp_leak_conns`) — the Burp-process IP-leak guard (parses `ss` output for
  public-IP connections from the Burp process). Tested, never called from the
  live Burp dispatch path — despite having previously been treated as shipped,
  nothing in a real run actually invokes it today.
- `agent/swarm_claim.py` — decentralized claim/lease over worklist items
  (atomic `os.link()` lease, TTL, fencing token). Its dependency `swarm_bus.py`
  IS wired (`orchestrator.py:2080,2893`, `blackboard.py:176`), but nothing calls
  `swarm_claim`'s own claim/reap functions.

`agent/writeup_fallback.py` is NOT in this list — its own docstring already
says it's an intentional, not-yet-wired skeleton, so it was never a silent drift.

**Wiring checklist — don't let a shipped phase/tool/capability go silently
unused.** `battery`'s phase shipped, tested, merged — and then ran nowhere in
a real eval benchmark for a day, because the eval harness hardcoded its own
`--phases` list instead of deriving it. Every item below has a test that goes
red the moment it drifts (`agent/tests/test_phase_wiring_consistency.py`
enumerates the phase-list ones explicitly). When you add a new entry to
`agent/config.py:PHASES`, update/verify:
1. `eval/run_eval.py:_default_pipeline_fn` — derives from `config.PHASES`
   (`",".join(config.PHASES)`); if it ever goes back to a literal string, update it.
2. `dsh-integration/package/dsh-tool-amaterasu/lib/index.js`'s `amaterasu_run`
   tool description — the prose `recon→…→report` arrow-list.
3. `agent/orchestrator.py`'s `--phases` CLI default and `run()`'s
   `phases = phases or PHASES` fallback — these already derive by reference;
   just confirm nobody inlined a literal.
4. `agent/dsh_bridge.py`'s `run` subcommand — same by-reference-default shape.
5. `agent/tui/widgets/chrome.py`'s phase strip (moved out of `agent/tui/app.py`
   in the Task 7 shell decomposition, 2026-10-23) — already reads
   `config.PHASES` directly.
When you add a new tool, decide deliberately whether it belongs in
`agent/mcp/arsenal_mcp_server.py`'s `EXPOSED` dict per the criteria above (check
`avoid_when`/`what_for` in `tools.yaml` for writes/state-change/flood/DoS
language before exposing it), and if it's human-only, add an
`agent/playbooks/<tool>.md` so it's still discoverable by a hunt agent as a
suggestion. `agent/tests/test_exposed_tools_safety_invariant.py` pins the
current human-only set so an addition there needs an explicit, reviewed change.
For a non-arsenal MCP tool (replay, memory, rag, hackerone, burp, chrome), the
real gate is `agent/provider.py:DEFAULT_ALLOWED` — the DeepSeek/hybrid bridge
(`agent/deepseek/mcp_bridge.py:_tool_allowed`) and the claude-code path both
filter every call through it by exact fully-qualified name (no `mcp__<server>__*`
wildcard for replay), so a tool registered on its MCP server but missing from
this list is unreachable from the hunt loop even though it "exists" — this is
exactly how `probe_many` shipped dead (see slice-0 fix wave).

## Layout Notes

- `agent/`, `rag/`, `arsenal/`, `plugin/` — the four code packages, each with its
  own `tests/` and `config.py`.
- `skills/` — 66 hunt skills (one dir each, `SKILL.md`). `plugin/assemble.py`
  symlinks/copies these + `agents/` (roles) + `commands/` into the installable
  plugin layout. `agent/roles/` is the **source** (11 roles); the committed `agents/`
  is a regenerated copy — edit the role, then re-run `assemble`, don't hand-edit
  `agents/`. Command bodies also live in `assemble.py` (`_COMMANDS`), not `commands/`.
- `dependencies/` — runtime tool scripts (tracked) + `audit-sources/` (vendored
  third-party corpora, gitignored/regenerable) + `mcp/` servers.
- `tools/{bbd_scraper,watchstack_scraper}/` — the scrapers that regenerate the B/B2
  knowledge-base corpora (each fully tested).
- `targets/<apex>/` — per-engagement state (gitignored).
- `scout/` (`amaterasu.scout`), `ledger/` (`amaterasu.ledger`) — operator-facing CLI
  layer. Scout ranks candidate HackerOne programs (payout × under-scanned × Ledger
  down-weight), lists a program's candidate apexes, and seeds a pre-run Hypothesis via
  two LLM roles; the Ledger tracks every `confirmed` finding through to a terminal
  status (`submitted`/`paid`/`rejected`/`withdrawn`), indexing — never owning — the real
  finding file under `targets/<apex>/findings/`.
- `knowledge-base/`, `rag/index`, `arsenal/manifest` — bulky generated corpora;
  gitignored and rebuildable, not edited by hand — except `knowledge-base/technique-kb/`
  (B3 above), which is tracked in git and swarm/hand-authored, not scraped.
- `agent/mcp/amaterasu-mcp.json` — MCP server registry: `rag`, `hackerone`,
  `burp` (needs `BURP_MCP_PROXY_JAR`; the old `BURP_MCP_JAR` name still works as a
  legacy fallback — see `agent/preflight.py`), `arsenal` (the curated tool table — see Safety
  above), `replay`, `memory`, `cve`, `chrome`. (`caido` is wired
  as a bridge inside `arsenal/strix_bridge.py`, not as its own top-level MCP
  server entry here.) `capabilities` (`agent/mcp/capabilities_mcp_server.py`) is
  deliberately NOT in this tracked registry — its `invoke_capability` takes
  `in_scope` and `confirm` straight from the caller, bypassing `EXPOSED`, the
  arg policy and the scope gate (see its module docstring). It stays on disk
  for deliberate operator use only, via an explicit, untracked, operator-owned
  registry passed with `claude --mcp-config <path>` — never added back to
  `.mcp.json` or `agent/mcp/amaterasu-mcp.json`
  (`agent/tests/test_capabilities_not_in_tracked_registries.py` pins this).
- `agent/tui/` — the Textual cockpit, the single UI for attaching to a live or
  finished hunt run (superseded the React/FastAPI web dashboard, retired
  2026-10-23). Tails `events.jsonl` natively instead of a websocket stream; its
  Reasoning view's causal tree reuses `agent/graph.py`'s `build_graph()`
  derivation. Accepts steering directives (`directives.jsonl`, drained at the
  hunt boundary, scope-gated). `agent/cost_report.py` summarizes a run's
  cost/tool/loop telemetry from the same events. `python3 -m amaterasu.agent.tui
  [<apex>]` is the entry point (`agent/tui/__main__.py`): `[<apex>]`
  spawns-or-attaches with no confirm card (a deliberate, plan-sanctioned
  exception to the confirm-before-spawn rule below — `program.txt` lives in
  the operator's `--scope` dir, never in `targets/<apex>/`, so the preflight
  routinely refuses a FRESH spawn but still attaches read-only to a prior
  run); no-arg opens `agent/tui/home/screen.py`'s `HomeApp`, where every
  launch (a full hunt, a phase subset, or a catalog tool) is confirm-gated
  behind a card showing the exact argv, re-checked for a since-started
  concurrent run immediately before it spawns (not just when the card
  opened); `↵` there attaches read-only to any target with run history,
  including a scaffolded-but-never-run program
  (`program.txt`/`00-scope.md`, no `state.json` yet). `picker.py` holds only
  the pure scan/argv helpers Home's scan and launch cards consume. See
  `agent/tui/README.md`.
```
