# amaterasu — Agent MCP Hands (sub-project A4b)

**Date:** 2026-06-16
**Status:** Design approved, ready for implementation plan
**Project:** amaterasu (umbrella) → sub-project **A: Arsenal** → slice **A4b**

---

## 1. Context

amaterasu fuses the workspace's hacking capabilities into one impact-first
bug-bounty agent. Build order **B → B2 → C → A**, A as **A1 → A2/A3 → A4**, A4 as
**A4a → A4b (this spec) → A4c**.

- **A4a** — agent orchestrator spine (`amaterasu/agent/`): deterministic phase
  machine (scope→recon→rank→analyst→hunt→validate→report) over a two-level file
  blackboard; specialized agents dispatched via a pluggable `LLMProvider`
  (`ClaudeCodeProvider` = `claude -p` headless). DONE.
- **A4b (this spec)** — give the LLM agents **real hands via MCP**: wire an
  amaterasu MCP bundle (`rag_search` + HackerOne + Burp + Caido) into the
  provider so hunt/validate can proxy requests, pull program intel, and run
  ad-hoc retrieval — plus a **preflight + decision gate** so a missing Burp never
  silently degrades a run, and CLI polish (`--phases` / `--provider` / `--burp`).
- **A4c** (next) — browser-use, Claude Code plugin packaging, fine prompt-tuning.

**North star — IMPACT-first.** MCP hands sharpen the highest-impact phases: Burp
makes every PoC request auditable/replayable (clean evidence), `rag_search` lets
the hunt agent fetch the exact technique/CVE mid-hunt, HackerOne supplies program
policy + disclosed-report context. A4a's three-layer scope safety stays intact.

---

## 2. What A4b adds (and what stays)

| Area | A4a (today) | A4b change |
|---|---|---|
| `provider.py` | `claude -p` headless, no MCP | + `mcp_config` + `allowed_tools` → `--mcp-config`/`--strict-mcp-config`/`--allowedTools` |
| MCP bundle | none | `amaterasu/agent/mcp/amaterasu-mcp.json` (rag/hackerone/burp/caido) |
| Burp availability | n/a | **preflight + decision gate** — never silently run without Burp |
| hunt/validate hands | Bash via prompt (no MCP) | Bash(curl/python/jq) + `mcp__burp__*` + `mcp__rag__rag_search` + `mcp__hackerone__*` |
| analyst | code `C.query` | unchanged (deterministic, no MCP) |
| CLI | `--scope/--max-hunts/--model/--mock` | + `--phases`, `--provider`, `--burp` |

**Unchanged:** the phase machine, blackboard, scope gate + ROE + post-PoC
scope-audit, the deterministic analyst, and `--mock` (which stays fully offline,
bypassing MCP/preflight).

**Out of scope for A4b (→ A4c):** browser-use, Claude Code plugin packaging /
install.sh, fine prompt-tuning of the role prompts.

---

## 3. The MCP bundle

`amaterasu/agent/mcp/amaterasu-mcp.json`:

```json
{
  "mcpServers": {
    "rag":       {"command": "python3", "args": ["-m", "amaterasu.rag.mcp_server"]},
    "hackerone": {"command": "python3", "args": ["claude-bug-bounty/mcp/hackerone-mcp/server.py"]},
    "burp":      {"command": "java", "args": ["-jar", "${BURP_MCP_JAR}",
                  "--sse-url", "${BURP_MCP_URL:-http://localhost:9876}"]},
    "caido":     {"command": "python3", "args": ["claude-bug-bounty/mcp/caido-mcp-client/server.py"]}
  }
}
```

| Server | Source | Used for | Availability |
|---|---|---|---|
| `rag` | C (`amaterasu/rag/mcp_server.py`, `rag_search`/`rag_stats`) | agent's ad-hoc mid-hunt retrieval (technique / bypass / CVE) — complements the deterministic analyst | **always** (python) |
| `hackerone` | cbb (`mcp/hackerone-mcp/server.py`, public endpoints) | program policy, disclosed-report context, scoring | **always** (python) |
| `burp` | PortSwigger Burp MCP (SSE) | proxy hands: send/replay requests through Burp (logged, auditable) | **optional** (needs Burp up) |
| `caido` | cbb caido client | alternative proxy | **optional** |

`rag` + `hackerone` are local python processes — always available. `burp` /
`caido` need external setup; their availability drives the preflight gate (§5).

### Burp setup (one-time)

Burp MCP is NOT "just open Burp". Required:
1. Burp Suite running.
2. Install the **"MCP Server"** extension (PortSwigger BApp Store) — it exposes
   Burp's API over an MCP SSE endpoint (default `http://localhost:9876`).
3. Enable the extension; confirm it is listening.
4. Set `BURP_MCP_JAR` (path to the MCP proxy jar, if your setup uses one) and/or
   `BURP_MCP_URL` in the environment; the bundle reads them.

`RUNNER.md`/`AGENT.md` will document this; the preflight error message links to it.

---

## 4. Provider wiring

`ClaudeCodeProvider` gains optional MCP support (default behavior unchanged, so
A4a tests stay green):

```python
class ClaudeCodeProvider:
    def __init__(self, mcp_config: Path | None = None,
                 allowed_tools: list[str] | None = None): ...
    def complete(self, prompt, *, model, max_turns, timeout, tools_on) -> str:
        # builds: claude -p <prompt> --permission-mode bypassPermissions
        #         --max-turns N --model M --output-format json
        #   + if mcp_config: --mcp-config <file> --strict-mcp-config
        #                    --allowedTools <comma-joined allowed_tools>
        #   + (--disable-slash-commands unless tools_on)
```

Default allowed tools (the agent's hands):

```python
DEFAULT_ALLOWED = ["Bash(curl:*)", "Bash(python3:*)", "Bash(jq:*)",
                   "mcp__rag__rag_search", "mcp__hackerone__*", "mcp__burp__*"]
```

`dispatch.run_agent` passes the MCP-enabled provider for tool-using roles
(`hunt`, `validate`); `report` uses a no-tools provider (it only writes prose).
The orchestrator builds the provider from the preflight result (Burp tools are
dropped from `allowed_tools` when Burp is off).

**Skills stay off** (`--disable-slash-commands`): per the engine eval, auto-loaded
skills add ~0 capability for ~12-15k tokens; the agent gets skill/CVE knowledge
through `rag_search` (retrieval) + the deterministic analyst instead. That is the
token-efficient firepower.

---

## 5. Preflight + Burp decision gate

A missing Burp must **never silently** make the agent run without it — the user
decides. `amaterasu/agent/preflight.py`:

```python
def probe_burp(url: str, timeout: float = 1.0) -> bool   # TCP/HTTP reachability
def preflight(*, burp_mode: str, burp_url: str, interactive: bool,
              input_fn=input, log_fn=print) -> dict       # -> {"burp": "on"|"off"}
```

`--burp` modes:
- **`auto`** (default):
  - Burp reachable → `{"burp": "on"}`.
  - Burp NOT reachable + `interactive` → print a clear warning + the Burp setup
    hint, then ask `Continue without Burp? [y/N]` via `input_fn`; `y` →
    `{"burp": "off"}`, anything else / EOF → **abort** (raise `PreflightAbort`).
  - Burp NOT reachable + non-interactive (headless) → **abort** with a message:
    "Burp MCP not reachable — pass `--burp off` to run without it, or
    `--burp require` to enforce it." (No silent degrade.)
- **`require`** → abort if Burp not reachable (with setup hint).
- **`off`** → skip the probe, run without Burp (Burp tools removed from
  `allowed_tools`), no warning.

`interactive` is derived from `sys.stdin.isatty()` (TTY → interactive). `rag` and
`hackerone` are python-local and never trigger the gate. `--mock` skips preflight
entirely.

The orchestrator runs preflight once, before the hunt phase, and threads the
result into the provider it builds.

---

## 6. CLI polish

```bash
amaterasu hunt <apex> --scope <dir>
       [--max-hunts 8] [--model sonnet] [--provider claude-code]
       [--phases recon,rank,analyst,hunt,validate,report]
       [--burp auto|require|off] [--mock]
```

- **`--phases`** — run only the named phases (comma list). The orchestrator
  filters its loop: e.g. `--phases recon,rank,analyst` maps the surface without
  spending LLM tokens on hunt/validate.
- **`--provider`** — select the LLM provider from a small registry (only
  `claude-code` in A4b; the abstraction is ready for DeepSeek/Ollama later).
- **`--burp`** — see §5.

---

## 7. Project skeleton

```
amaterasu/agent/
├── mcp/
│   └── amaterasu-mcp.json     # the bundle (rag/hackerone/burp/caido)
├── preflight.py               # probe_burp + preflight gate
├── provider.py                # + mcp_config / allowed_tools (modified)
├── orchestrator.py            # + --phases / --provider / --burp + preflight wiring (modified)
└── tests/
    ├── test_provider_mcp.py
    ├── test_preflight.py
    └── test_orchestrator_phases.py
```

---

## 8. Testing (TDD)

- **`test_provider_mcp`** — with `mcp_config`, the built argv contains
  `--mcp-config`, `--strict-mcp-config`, and `--allowedTools` with the list;
  without it, the argv matches A4a exactly (subprocess mocked). No real `claude`.
- **`test_preflight`** —
  - `off` → `{"burp": "off"}`, probe never called;
  - `require` + down (fake `probe_burp` False) → raises `PreflightAbort`;
  - `auto` + up → `{"burp": "on"}`;
  - `auto` + down + non-interactive → raises `PreflightAbort` (no silent run);
  - `auto` + down + interactive + `input_fn` returns "y" → `{"burp": "off"}`;
    returns "n"/"" → raises `PreflightAbort`.
- **`test_orchestrator_phases`** — `run(..., phases=["recon","rank","analyst"])`
  with a `FakeProvider` makes ZERO hunt/validate/report agent calls (provider
  records no hunt prompt); full phases still hunt. `--mock` path still offline
  (regression of A4a's end-to-end).
- **Bundle JSON** — `amaterasu-mcp.json` parses and declares the four servers.

---

## 9. Non-goals (YAGNI)

- No browser-use / vision automation (A4c).
- No Claude Code plugin packaging / install.sh (A4c).
- No fine prompt-tuning of the role prompts (A4c).
- No authenticated HackerOne (submit/private scope) — public endpoints only,
  as the existing cbb server provides.
- No new LLM provider implementations (registry returns `ClaudeCodeProvider`;
  the protocol is ready for more later).
- A4b does NOT auto-install the Burp MCP extension — it only detects + gates.

---

## 10. Open considerations

- **Burp probe method.** `probe_burp` does a cheap TCP connect (or HTTP GET) to
  `BURP_MCP_URL` with a short timeout; it does not validate the MCP handshake
  (that happens when `claude -p` actually connects). A reachable port is the
  signal; a misconfigured extension surfaces as an MCP error inside the agent
  run, logged but non-fatal.
- **Caido** mirrors Burp's optional/preflight treatment if a user enables it; A4b
  ships the bundle entry but only gates on Burp (the primary proxy). Caido
  gating is a trivial future extension.
- **allowed_tools breadth.** `Bash(curl:*)`/`Bash(python3:*)` give the hunt agent
  raw request capability; scope safety remains the ROE + post-PoC scope-audit
  (A4a), not a per-request gate. Burp-as-proxy is the preferred path because it
  makes requests auditable. This is the same trust model as the engine.
- **`--phases` + resume.** `--phases` composes with A4a's automatic resume: a
  `recon,rank,analyst` map run, then a later `hunt,validate,report` run over the
  same `targets/<apex>/` continues from the persisted blackboard.
