# amaterasu Agent Orchestrator (A4a)

The impact-first hunt spine. A deterministic phase machine drives specialized
agents that communicate through a two-level file blackboard.

## Run

    python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir>
    python3 -m amaterasu.agent.orchestrator <apex> --scope <dir> --mock      # offline dry-run

Phases: scope → recon → rank → analyst → hunt → validate → report.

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

Out of scope here (A4b): MCP Burp/Caido/HackerOne, browser-use, Claude Code
plugin packaging, fine prompt-tuning.
