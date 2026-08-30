# amaterasu Agent Orchestrator (A4a)

The impact-first hunt spine. A deterministic phase machine drives specialized
agents that communicate through a two-level file blackboard.

## Run

    python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir>
    python3 -m amaterasu.agent.orchestrator <apex> --scope <dir> --mock      # offline dry-run

Phases: scope → recon → rank → analyst → hunt → validate → report.

**First run on a new target: do NOT pass `--tier all`.** `--tier` (default
`core`) controls how much the `fingerprint` phase chews on. `core` = explicit
scope assets only. `all`/`internal` pulls in every wildcard-zone host
subfinder found (can be hundreds-to-thousands) and fingerprints all of them in
one shot — slow and token-heavy. Run `core` first, look at the surface, then
widen with `--tier internal`/`all` only if you deliberately want the full
sweep.

- **Deterministic (code):** scope gate, recon (A3 runner), rank (impact-first),
  analyst (C `query` → intel, zero LLM tokens), scope-audit, blackboard.
- **LLM (claude -p via the provider):** hunt, validate, report.

## Blackboard

    targets/<apex>/state.json           # scope, subdomains, intel, confirmed roll-up
    targets/<apex>/<subdomain>/state.json   # surface, tested, candidates, confirmed
    targets/<apex>/report.md

Atomic saves → Ctrl-C safe + resumable.

## Safety

Three layers: pre-dispatch scope gate (no agent at an out-of-scope host) + ROE in
every prompt + deterministic post-PoC scope audit (a PoC touching an out-of-scope
host — including via a `Host:` header — is NOT promoted to confirmed). Aggressive
tools stay `--confirm`-gated by A3.

> Scope note: the cbb matcher treats `*.t.com` as subdomains only — the bare apex
> `t.com` is NOT in scope under a wildcard. If a program lists the apex itself,
> add `t.com` explicitly to `program.txt`.

## LLM decoupling

`provider.py` defines `LLMProvider`; `ClaudeCodeProvider` is the default. Swapping
to a local LLM / DeepSeek / OpenAI is a new provider class — zero orchestrator
changes.

Out of scope here (A4a): MCP Burp/Caido/HackerOne, browser-use, Claude Code
plugin packaging, fine prompt-tuning.

## MCP hands (A4b)

hunt/validate agents get MCP tools via `amaterasu/agent/mcp/amaterasu-mcp.json`:

- `rag` — ad-hoc `rag_search` mid-hunt (always available; local python).
- `hackerone` — program policy + stats intel (public GraphQL). `get_program_policy`
  + `get_program_stats` work; `search_disclosed_reports` is degraded (H1 removed the
  public `hacktivity_items` query) and points callers to `rag_search` for prior-art.
- `burp` — proxy hands: send/replay requests through Burp (auditable). Optional.
- `cve` — NVD CVE lookups for the cve-analyst phase (optional `NVD_API_KEY`).

### Burp MCP setup (one-time)

Burp MCP is not "just open Burp":

1. Run Burp Suite.
2. Install the **"MCP Server"** extension from the BApp Store and enable it
   (it listens on an SSE endpoint, default `http://localhost:9876`).
3. Export `BURP_MCP_URL` (and `BURP_MCP_JAR` if your setup uses the proxy jar).

### Burp gate

A missing Burp never silently degrades a run:

    --burp auto      # default: if Burp is down, warn + ask (interactive) or
                     #          abort (headless). Never runs silently without it.
    --burp require   # abort if Burp is not reachable
    --burp off       # run without Burp on purpose (agent uses Bash curl)

### CLI

    python3 -m amaterasu.agent.orchestrator <apex> --scope <dir> \
        [--phases recon,rank,analyst] [--provider claude-code] [--burp auto] [--mock]

`--phases` runs a subset (e.g. map the surface without spending LLM tokens on
hunt/validate); it composes with automatic resume over `targets/<apex>/`.

## Install as a Claude Code plugin (A4c)

    ./amaterasu/install.sh            # assemble the layout + print the /plugin commands

Then, inside Claude Code (the marketplace registry, not a raw symlink):

    /plugin marketplace add <abs-path>/amaterasu
    /plugin install amaterasu@amaterasu

This assembles the plugin layout (55 skills symlinked from `arsenal/skills/`, the
5 role agents, 3 slash commands) and registers it. The skills auto-load by topic
and `/amaterasu-hunt <apex> <scope>` / `/amaterasu-recon` / `/amaterasu-validate`
drive the engine. The autonomous CLI is unchanged.

## Visual exploration (browser-use)

The `explore` agent drives `tooling/browser-use/run.sh` (vision browser) for
JS-heavy/SPA targets and evidence screenshots. It is optional and graceful: if
the browser-use venv / vision-LLM key isn't set up, the agent reports it and
continues. It is a last resort (a vision-LLM call per step) — prefer the A3
runner + rag_search first.
