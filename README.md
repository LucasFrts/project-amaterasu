<p align="center">
  <img src="assets/banner.svg" alt="amaterasu — impact-first bug-bounty agent" width="100%">
</p>

<p align="center">
  <b>Impact-first bug-bounty agent — recon to report, autonomous or interactive.</b><br>
  <sub>RAG-grounded · scope-safe · token-efficient · LLM-decoupled · egress-isolated.</sub>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#safety">Safety</a> ·
  <a href="#egress">Egress</a>
</p>

---

**amaterasu** fuses a whole workspace of offensive tooling into **one impact-first
agent**. Every decision is grounded in a local RAG knowledge base, the offensive
arsenal runs behind a deterministic scope gate, all traffic leaves through an
isolated egress mesh, and a multi-agent hunt loop prioritizes demonstrable impact
(RCE → context-CVE → zero-day) and kills weak findings fast.

It runs two ways from the same asset set:

- **Autonomous CLI** — `python3 -m amaterasu.agent.orchestrator <apex> --scope <dir>`
- **Interactive Claude Code plugin** — `./install.sh`, then `/amaterasu-hunt`

The provider default is **hybrid** (local ollama CHEAP tier → DeepSeek bulk/fallback
→ Opus senior); the engine is LLM-decoupled, so any backend (DeepSeek, Claude, OpenAI,
local) is a one-class swap.

---

## Architecture

Built in layers (`B → B2 → B3 → C → A1 → A2 → A3 → A4`):

| Layer | Module | What it is |
|---|---|---|
| **B**  | `knowledge-base/bugbountydaily/` | 619 bug-bounty writeups scraped to `.md` |
| **B2** | `knowledge-base/watchstack-cve/`  | 713 CRITICAL/HIGH 2024–2026 CVEs with PoC links |
| **B3** | `knowledge-base/technique-kb/`  | 45 swarm-built generic technique entries across 22 vuln classes (injection points, mutation-expandable payloads, typed success oracles); tracked in git, not scraped |
| **C**  | `rag/` | local `bge-small` embeddings + ChromaDB + impact-first `rag_search` (MCP) |
| **A1** | `arsenal/manifest.yaml` | audit of 232 workspace assets → 61 curated capability clusters |
| **A2** | `arsenal/skills/`, `skills/` | 66 materialized hunt skills, indexed into C |
| **A3** | `arsenal/runner.py` | scope-safe runner over 35 tools (Kali docker, fail-closed + confirm gates, egress-aware) |
| **A4a**| `agent/` | orchestrator spine over a two-level file blackboard + a reasoning layer (Strategist, two-tier memory, impact validation, stateful replay, deep crawl, copilot, active-exploration mini-bot) |
| **A4b**| `agent/mcp/` | MCP hands — Burp proxy + HackerOne intel + `rag_search` + `memory` + `replay` |
| **A4c**| `plugin/`, `.claude-plugin/` | installable Claude Code plugin + browser-use |

**Design philosophy:** deterministic code wherever possible (scope, recon, rank,
RAG retrieval, report assembly); an LLM only where judgment is genuinely required
(hunt, validate, report). Agents never chat freely — they communicate through a
two-level file blackboard, so there are no runaway loops or token burn. Every
external dependency (provider, blackboard, scope) is injectable, which is why
`--mock` works and the test suite is deterministic.

---

## The hunt pipeline

```
scope ─▶ recon ─▶ fingerprint ─▶ triage ─▶ battery ─▶ explore_bot ─▶ cve_analyst ─▶ hunt ─▶ auth_hunt ─▶ strix_exploit ─▶ validate ─▶ report
 code    code     deterministic   LLM+code    code       LLM            LLM           LLM     LLM+code    LLM (opt tool)   LLM+code     LLM
 gate                                                                                                                       (7-Q gate)
        └────────── reasoning overlay: Strategist + memory recall brief the hunter;
                    impact validation injects authz-replay EVIDENCE into the 7-Q gate ──────────┘
```

- **fingerprint** (deterministic): per-host httpx-fp + nuclei + katana + linkfinder +
  secrets-hunter → server tech/versions/waf/cdn/headers/cve · client frameworks/libs ·
  js endpoints/sourcemaps/secrets.
- **triage**: deterministic tech→class signals + a fast analyst → ranked `suspected`
  vuln classes with evidence. Does **not** confirm.
- **battery** (deterministic, zero-LLM): a pre-hunt exploit battery — SSRF/open-redirect/
  CORS/host-header seed templates — injected as 7-Q-gate evidence.
- **explore_bot**: a cheap, qwen-driven active-exploration mini-bot — wanders a few
  screens then attempts one create→view→edit flow, looking for business-logic abuse a
  deterministic scanner wouldn't notice; writes purely advisory surface/suspected
  entries, never auto-confirmed (see the reasoning layer below).
- **hunt**: top-N suspected classes per host, each a specialized hunt agent
  (persona + matching skill + tool + MCP) seeded with the triage signal.
- **auth_hunt**: an authenticated pass over stateful surface — captures a session
  instance and drives own/cross/unauth authz replay (see the reasoning layer below).
- **strix_exploit**: an optional-tool exploit pass over already-triaged candidates;
  its findings land as scope-audited hypotheses, never auto-confirmed.
- **validate**: every candidate runs the **7-Question Gate**; flaky signals are
  re-tested to kill false positives. Impact validation (`agent/impact_validation.py`)
  runs deterministic authz replay and injects the verdict as **EVIDENCE** into the
  gate — the gate still owns the promote decision.

The phase machine is **resumable** — state lives in
`targets/<apex>/<subdomain>/state.json` (atomic, auditable). Re-running continues
where it left off. Burp is the agents' request/response lens throughout
(default `--burp auto`; a missing Burp never silently degrades a run).

### Model selection (cost-optimized)

Provider default is **hybrid** (ollama CHEAP tier → DeepSeek → Opus senior; an absent
or unstable local tier degrades to DeepSeek). A per-phase map picks a tier:

Every default tier runs on **`deepseek-flash`** (DeepSeek-V4.1-Flash): it is the
newer model version AND 4.4x cheaper on input / 3.3x on output than
`deepseek-v4-pro`. The tiers differ by **thinking effort**, not by model:

| Tier | Wire model | Thinking | Used for |
|---|---|---|---|
| `MODEL_CHEAP` | `deepseek-flash` | off | triage, report, no-signal / low-confidence hunt |
| `MODEL_MID`   | `deepseek-flash` | per `thinking_for()` | cve_analyst, hunt on real leads, validate |
| `MODEL_HEAVY` | `deepseek-flash` | max | senior consult only — never an auto phase model |

`MODEL_CHEAP` carries a tier marker (`deepseek-flash:cheap`) so HybridProvider can
tell the local-Ollama-eligible tier from the bulk tier; `config.wire_model()`
strips it at the single point that talks to the API. `deepseek-v4-pro` is opt-in
only, via `--model deepseek-v4-pro`.

`--model X` forces X on every phase. `--provider claude-code` forces the legacy
Claude path (the old opus/sonnet/haiku mapping).

### Senior consult layer

The hunt agent consults a senior tier (`MODEL_HEAVY`) at key moments — `blocked`,
a `strong_candidate` it can't close, `unknown_surface`, or `needs_chaining`. The
senior is read-only (RAG + Burp read + evidence), **advises only** (never sends
attack traffic, never confirms), and returns a concrete next-step plan the hunter
executes and the validator confirms.

Bounded so it never undoes the savings: proportional budget
(`max(1, ceil(hosts/5))` consults/run), 1 consult per lead, an evidence bar, and a
situation cache. An impact-class candidate the validator rejects earns one forced
consult before it is discarded.

### Reasoning layer

A deterministic-where-possible reasoning overlay sits on top of the pipeline (all
merged to `main`, zero new auto-LLM phases):

- **Strategist** (`agent/strategist.py`, `agent/strategist_effects.py`,
  `agent/pivots.py`) — turns weak signals into ranked next moves and pivots that
  brief the hunter before it spends a hunt.
- **Two-tier memory** (`agent/mcp/memory_mcp_server.py`, `MemoryWriter` + recall) —
  a retrieval-first hunter recalls prior findings/dead-ends so it doesn't relitigate
  solved surface.
- **Impact validation** (`agent/impact_validation.py`) — deterministic own/cross/unauth
  authz replay, injected as EVIDENCE into the 7-Q gate.
- **Stateful replay harness** (`agent/replay.py`, `agent/mcp/replay_mcp_server.py`) —
  capture a live request/session instance and replay it for authz + race probing.
- **Deep crawl** (`agent/crawl.py`) — authenticated endpoint harvest that feeds the
  hunt worklist.
- **Active-exploration mini-bot** (`agent/perceive_think_act.py`, `agent/explore_bot.py`)
  — the `explore_bot` phase. A generic capture → analyze (one LLM `Decision`) → act
  loop (`run_loop`) that `explore_host` drives toward one wander-then-create→view→edit
  flow, writing only advisory surface/suspected entries.
- **Copilot** (`agent/copilot.py`, `agent/copilot_control.py`) — a shared-drive
  interactive control channel over a live run.

---

## Install

```bash
# Python deps for the RAG + agent layers
python3 -m pip install -r requirements.txt          # chromadb, sentence-transformers, mcp

# Secrets/config: copy the example and fill in keys (gitignored)
cp .env.example .env                                 # set DEEPSEEK_API_KEY, PROTONVPN_WIREGUARD_PRIVATE_KEY

# Build the RAG index (one-time; downloads ~120MB bge-small)
python3 -m amaterasu.rag.build ingest

# (optional) build the Kali tool-runner image
docker compose -f arsenal/docker/docker-compose.yml up -d

# (optional) install as a Claude Code plugin: assemble the layout, then register
./install.sh                                         # assembles + prints the /plugin commands
# in Claude Code:
#   /plugin marketplace add /abs/path/to/amaterasu
#   /plugin install amaterasu@amaterasu
```

> **Package rooting:** this repo *is* the Python package `amaterasu`. Runtime
> `python3 -m amaterasu.…` commands run from the **parent** dir; `pytest` runs from
> **inside** the repo (`conftest.py` roots imports — no `PYTHONPATH` needed). The
> checkout directory must be named `amaterasu`.

---

## Usage

### Autonomous hunt

```bash
python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir> \
    [--phases recon,fingerprint,triage] [--burp auto|require|off] \
    [--egress proxy|direct|off] [--mock] [--model X] [--provider claude-code]
```

- `--phases` runs a subset (e.g. a cheap surface map without the LLM hunt).
- `--mock` runs the whole flow offline with fakes — verify the wiring without
  spending tokens or touching the network.
- `--egress` selects the traffic path (see [Egress](#egress)).
- Authenticated sessions: seeded from `targets/<apex>/credentials.json`. See
  [`docs/login-descriptor.md`](docs/login-descriptor.md) for the login descriptor.

### Retrieval (the knowledge base)

```bash
python3 -m amaterasu.rag.build query "blind ssrf to file read" --source arsenal --k 8
python3 -m amaterasu.arsenal.runner list           # the curated tool catalog
python3 -m amaterasu.arsenal.runner doctor         # container + tool health
```

### Program ranking + findings ledger (operator-facing)

```bash
python3 -m amaterasu.scout.cli rank --programs <p1> <p2>    # rank HackerOne programs: payout x under-scanned x Ledger adjustment
python3 -m amaterasu.scout.cli apexes <program>             # list a program's candidate apexes
python3 -m amaterasu.scout.cli hypothesize <program> <apex> # seed a pre-run first-guess hypothesis (2 LLM roles; else pure code)
python3 -m amaterasu.ledger.cli add|update|list|stale       # cross-program findings ledger: confirmed -> submitted/paid/rejected/withdrawn
```

### Interactive (Claude Code)

Run `./install.sh`, then in Claude Code register the marketplace + plugin. The
hunt skills auto-load by topic and:

```
/amaterasu-hunt <apex> <scope-dir>      # full autonomous hunt
/amaterasu-recon <apex> <scope-dir>     # cheap surface map (recon + fingerprint + triage)
/amaterasu-validate <apex>              # re-validate candidates + write the report
```

### Cockpit TUI (optional)

A live Textual terminal cockpit attaches read-only to a run (plus pause/resume/
direct steering) and tails `events.jsonl` natively — no server, no database.
Superseded the old web dashboard (retired 2026-10-23).

```bash
python3 -m amaterasu.agent.tui <apex>   # attach to a live or finished run
```

See [`agent/tui/README.md`](agent/tui/README.md) for the views and keybindings.

---

## Safety

Scope safety is enforced in **three deterministic layers** — never LLM judgment:

1. **Pre-dispatch scope gate** — no agent or tool ever touches an out-of-scope
   host (anchored-suffix matcher; **fail-closed**: no scope file = everything denied).
2. **Rules of engagement** — every agent prompt is prefixed with scope + no
   destructive actions (no writes/deletes/spam/DoS).
3. **Post-PoC scope audit** — a finding whose PoC touched an out-of-scope host
   (including via a `Host:` header) is **not** promoted to confirmed.

Aggressive/exploit tools (sqlmap, metasploit) additionally require explicit
`--confirm`. Findings without a demonstrable, in-scope PoC are never reported.

---

## Egress

The host runs **no VPN** — the egress layer is the only IP cover, so `--egress` is
**required before hunting** and fail-closed by default.

```bash
./arsenal/docker/egress-up.sh                        # refresh VPNGate pool + bring up the mesh
python3 -m amaterasu.arsenal.runner run httpx  --target https://x --egress proxy   # rotated recon
python3 -m amaterasu.arsenal.runner run sqlmap --target https://x --egress direct  # trusted PoC
```

| Tier | Path | Use |
|---|---|---|
| `proxy`  | VPNGate pool rotation (HAProxy) | recon / scanning at volume |
| `direct` | ProtonVPN WireGuard (needs `.env` key) | trusted PoC traffic |
| `off`    | **bare real IP** | debug only — refuses a real target without `--i-know-this-leaks` |

Full prerequisites + a leak test live in [`docs/egress-bringup.md`](docs/egress-bringup.md).

---

## Project layout

```
amaterasu/
├── knowledge-base/   # B + B2 corpora (gitignored; rebuildable)
├── rag/              # C — embeddings + ChromaDB + query + MCP server
├── arsenal/          # A1 manifest, A2 skills, A3 runner + tool cards + docker + egress
├── agent/            # A4 orchestrator, blackboard, provider, scope gate, roles, MCP
├── scout/            # HackerOne program ranking + pre-run Hypothesis seeding
├── ledger/           # cross-program findings ledger (confirmed -> terminal status)
├── skills/           # 66 hunt skills (symlinked from arsenal/skills)
├── plugin/           # A4c plugin assembler
├── dependencies/     # runtime tool scripts + vendored corpora + MCP servers
├── tools/            # B/B2 scrapers (regenerate the knowledge base)
├── .claude-plugin/   # plugin manifest
└── install.sh        # assemble + register the Claude Code plugin
```

Specs and plans for every layer live under `docs/`.

---

## Status

Complete across all layers (`B → B2 → B3 → C → A1 → A2 → A3 → A4 a/b/c`) plus the egress
mesh, reasoning overlay, the TUI cockpit, and the Scout/Ledger operator layer. ~3200
tests across the agent, arsenal, RAG, plugin, TUI, and tools layers. Local-only (no
external distribution).

> Third-party corpora (writeups, CVE intel) are stored for local research /
> RAG grounding only — not redistribution. Attribution is preserved in every
> file's frontmatter. Use amaterasu only against targets you are authorized to test.
