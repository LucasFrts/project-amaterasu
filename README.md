<h1 align="center">🔴 amaterasu</h1>

<p align="center">
  <b>Impact-first bug-bounty agent — recon to report, autonomous or interactive.</b><br>
  <sub>RAG-grounded · scope-safe · token-efficient · LLM-decoupled.</sub>
</p>

---

amaterasu fuses a whole workspace of bug-bounty tooling into **one impact-first
agent**. It grounds every decision in a local RAG knowledge base, runs the
offensive arsenal behind a deterministic scope gate, and drives a multi-agent
hunt loop that prioritizes demonstrable impact (RCE → context-CVE → zero-day)
and kills weak findings fast.

It runs two ways from the same asset set:

- **Autonomous CLI** — `python3 -m amaterasu.agent.orchestrator <apex> --scope <dir>`
- **Interactive Claude Code plugin** — `./amaterasu/install.sh`, then `/amaterasu-hunt`

---

## Architecture

amaterasu was built in layers (`B → B2 → C → A1 → A2 → A3 → A4`):

| Layer | Module | What it is |
|---|---|---|
| **B** | `knowledge-base/bugbountydaily/` | 619 bug-bounty writeups scraped to `.md` |
| **B2** | `knowledge-base/watchstack-cve/` | 713 CRITICAL/HIGH 2024–2026 CVEs with PoC links |
| **C** | `rag/` | local `bge-small` embeddings + ChromaDB + impact-first `rag_search` (MCP) |
| **A1** | `arsenal/manifest.yaml` | audit of 232 workspace assets → 61 curated capability clusters |
| **A2** | `arsenal/skills/` | 55 materialized hunt skills, indexed into C |
| **A3** | `arsenal/runner.py` | scope-safe runner over 35 curated tools (Kali docker, fail-closed gate, confirm gate) |
| **A4a** | `agent/` | orchestrator spine: `scope → recon → rank → analyst → hunt → validate → report` over a two-level file blackboard |
| **A4b** | `agent/mcp/` | MCP hands — Burp proxy + HackerOne intel + `rag_search`, with a Burp decision gate |
| **A4c** | `plugin/`, `.claude-plugin/` | installable Claude Code plugin (skills + agents + slash commands) + browser-use |

**Design philosophy:** deterministic code wherever possible (scope, recon, rank,
RAG retrieval, report assembly); an LLM only where judgment is required
(hunt, validate, report). Agents never chat freely — they communicate through the
blackboard, so there are no runaway loops or token burn.

```
scope ─▶ recon ─▶ rank ─▶ analyst ─▶ hunt ─▶ validate ─▶ report
 │        │        │        │          │         │          │
 code    A3       code    C.query    LLM       LLM+code   LLM
 gate   runner   impact-   (intel)   (skill    (7-Q gate) (report
        +JS-mine  first              +tool+MCP) +scope-    skill)
                                                 audit)
```

---

## Hunt pipeline (engine)

`recon → fingerprint → rank → triage → hunt → validate → report`

- **fingerprint** (deterministic): per-host via httpx-fp(JSON)+nuclei+katana+linkfinder+secrets-hunter → `subdomain.fingerprint` (server: tech/versions/waf/cdn/headers/cve · client: frameworks/libs · js: endpoints/sourcemaps/secrets) + flat `tech`.
- **triage**: deterministic tech→class signals + a fast `roles/triage.md` analyst (low turns, via Burp) → `subdomain.suspected` (ranked vuln classes with evidence). Does not confirm.
- **hunt**: Top-N (`--specialized-per-host`) suspected classes per host, each a specialized `run_agent("hunt", …, vuln_class=…)` (persona + matching skill) seeded with the triage signal, via Burp.

Burp is the agents' request/response lens throughout (default `--burp auto`).

### Model selection (cost-optimized)

Each LLM phase runs on its own model (no flags):

- triage / hunt(real leads) / validate → **sonnet 4.6**
- report → **haiku 4.5**
- hunt(no-signal root, or suspected with triage confidence < 0.6) → **haiku 4.5**
- opus 4.8 → never an auto phase model; only via the senior consult layer

`--model X` forces X on every phase (blunt override / escape hatch).

### Senior consult (opus)

The sonnet hunt agent can consult an opus **senior specialist** at key moments —
when `blocked`, on a `strong_candidate` it can't close, on an `unknown_surface`, or
when signals `needs_chaining`. The senior is read-only (RAG + Burp read + evidence),
**advises only** (never sends attack traffic, never confirms), and returns a concrete
next-step plan that the hunter executes and the validator confirms.

Bounded so it never undoes the savings: proportional budget
(`max(1, ceil(hosts/5))` consults/run), 1 consult per lead, an evidence bar
(no concrete signal+attempts → rejected), and a situation cache. An impact-class
candidate the validator rejects earns one forced consult before it's discarded.

---

## Install

```bash
# Python deps for the RAG + agent layers
python3 -m pip install -r amaterasu/requirements.txt          # chromadb, sentence-transformers, mcp

# Build the RAG index (one-time; downloads ~120MB bge-small)
python3 -m amaterasu.rag.build ingest

# (optional) build the Kali tool-runner image
docker compose -f amaterasu/arsenal/docker/docker-compose.yml up -d

# (optional) install as a Claude Code plugin: assemble the layout, then register
./amaterasu/install.sh                # assembles + prints the /plugin commands
# in Claude Code:
#   /plugin marketplace add /abs/path/to/amaterasu
#   /plugin install amaterasu@amaterasu
```

---

## Usage

### Autonomous hunt

```bash
python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir> \
    [--phases recon,rank,analyst] [--burp auto|require|off] [--mock]
```

- Engagement state lives in `targets/<apex>/<subdomain>/state.json` — atomic,
  resumable, auditable. Re-running continues where it left off.
- `--phases` runs a subset (cheap surface map without LLM hunt).
- `--burp` gates the Burp proxy: a missing Burp **never silently degrades** a run.
- `--mock` runs the whole flow offline with fakes (for verifying the pipeline).

### Retrieval (the knowledge base)

```bash
python3 -m amaterasu.rag.build query "blind ssrf to file read" --source arsenal --k 8
python3 -m amaterasu.arsenal.runner list           # the curated tool catalog
python3 -m amaterasu.arsenal.runner doctor         # container + tool health
```

### Interactive (Claude Code)

Run `./amaterasu/install.sh`, then in Claude Code `/plugin marketplace add
<amaterasu-path>` + `/plugin install amaterasu@amaterasu`. The 55 skills then
auto-load by topic and:

```
/amaterasu-hunt <apex> <scope-dir>      # full autonomous hunt
/amaterasu-recon <apex> <scope-dir>     # cheap surface map
/amaterasu-validate <apex>              # re-validate + report
```

---

## Safety

Scope safety is enforced in **three deterministic layers** — never LLM judgment:

1. **Pre-dispatch scope gate** — no agent or tool ever touches an out-of-scope
   host (reuses an anchored-suffix matcher; fail-closed: no scope file = denied).
2. **Rules of engagement** — every agent prompt is prefixed with scope + no
   destructive actions (no writes/deletes/spam/DoS).
3. **Post-PoC scope audit** — a finding whose PoC touched an out-of-scope host
   (including via a `Host:` header) is **not** promoted to confirmed.

Aggressive/exploit tools (sqlmap, metasploit) additionally require explicit
`--confirm`. Findings without a demonstrable, in-scope PoC are never reported.

---

## LLM decoupling

The agent talks to the LLM through an `LLMProvider` protocol
(`agent/provider.py`). The default `ClaudeCodeProvider` drives headless
`claude -p`. Swapping to a local model, DeepSeek, or OpenAI is a new provider
class — zero changes to the orchestrator or agents.

---

## Project layout

```
amaterasu/
├── knowledge-base/   # B + B2 corpora (gitignored; rebuildable)
├── rag/              # C — embeddings + ChromaDB + query + MCP server
├── arsenal/          # A1 manifest, A2 skills, A3 runner + tool cards + docker
├── agent/            # A4 orchestrator, blackboard, provider, roles, MCP bundle
├── plugin/           # A4c plugin assembler
├── .claude-plugin/   # plugin manifest
└── install.sh        # assemble + register the Claude Code plugin
```

Specs and plans for every layer live under `docs/superpowers/`.

---

## Status

Complete: B → B2 → C → A1 → A2 → A3 → A4 (a/b/c). 136 tests across the agent,
plugin, arsenal, and RAG layers. Local-only (no external distribution).

> Third-party corpora (writeups, CVE intel) are stored for local research /
> RAG grounding only — not redistribution. Attribution is preserved in every
> file's frontmatter. Use amaterasu only against targets you are authorized to test.
