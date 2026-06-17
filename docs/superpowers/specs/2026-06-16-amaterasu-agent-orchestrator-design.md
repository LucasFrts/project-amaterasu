# amaterasu — Agent Orchestrator Spine (sub-project A4a)

**Date:** 2026-06-16
**Status:** Design approved, ready for implementation plan
**Project:** amaterasu (umbrella) → sub-project **A: Arsenal** → slice **A4a**

---

## 1. Context

amaterasu fuses the workspace's hacking capabilities into one impact-first
bug-bounty agent. Build order **B → B2 → C → A**, A as **A1 → A2/A3 → A4**, and A4
is sliced into **A4a (this spec)** + A4b.

- **C** — RAG (`amaterasu/rag/`): local embeddings + ChromaDB + impact-first
  `query()` / `rag_search`. DONE.
- **A1** — capability manifest. **A2** — materialized skill corpus
  (`amaterasu/arsenal/skills/`) indexed into C. **A3** — scope-safe tool runner
  (`amaterasu/arsenal/runner.py`) + 35-tool registry + tool cards in C. DONE.
- **A4a (this spec)** — the **orchestrator spine**: a standalone CLI engine that
  drives an impact-first phase machine (scope → recon → rank → analyst → hunt →
  validate → report) over a file-based blackboard, dispatching specialized agents
  that communicate through the blackboard. Rewires the proven
  `Claude-BugHunter/engine/` to our layers (A3 runner, C retrieval, A2 skills).
- **A4b** (next) — MCP hands (Burp/Caido/HackerOne), browser-use, Claude Code
  plugin packaging, agent-prompt polish.

**North star — IMPACT-first.** Rank surface by impact tier (RCE→0…), hunt the
hottest first, kill weak findings fast (7-Question Gate), report only confirmed
findings with a demonstrable PoC. "Can the attacker do this RIGHT NOW?"

**Design philosophy (token-efficient, anti-loop).** Deterministic code wherever
possible (scope, recon mining, rank, dedup, RAG search, report assembly); an LLM
only where judgment is required (hunt, validate, report prose). Agents never chat
freely — they communicate through the blackboard, orchestrator-mediated, so there
are no infinite loops or runaway token burn.

---

## 2. What we adapt (reuse map)

`Claude-BugHunter/engine/` is already this orchestrator (deterministic phase
machine + on-disk blackboard + `claude -p` agent dispatch). A4a forks it into
`amaterasu/agent/` and rewires its dependencies:

| engine piece | A4a action |
|---|---|
| `engine.py` (phase machine, ROE, scope-audit) | adapt → `orchestrator.py` |
| `agent.py` (`run_agent` via `claude -p`, `extract_json`) | adapt → `dispatch.py` behind an **`LLMProvider` protocol** (decouple the LLM) |
| `state.py` (`state.json` blackboard) | adapt → `blackboard.py`, now **two-level** (apex + subdomain) |
| `recon.py` (SPA JS-mining) | reuse + add **A3 runner** recon tools |
| `skill_map.py` (static surface→skill) | replace with **`analyst` = C `query()`** (semantic, impact-ranked over A2 skills + tool cards + CVEs + writeups) |
| `scope.py` | reuse **A3 / cbb `scope_checker`** (same lineage) |
| ranking by class | align to **C impact tiers** |
| validate | + cbb `validate.py` (7-Question Gate) |

**Out of scope for A4a (→ A4b):** MCP Burp/Caido/HackerOne, browser-use, Claude
Code plugin packaging/install, fine prompt-tuning of the specialized agents.

---

## 3. Engagement layout — hierarchical, per target

Per target, a folder tree separates information by level (apex context vs
per-subdomain block):

```
targets/
  petiko.com/                 # APEX — whole-target scope + context
    state.json                # apex blackboard (below)
    CONTEXT.md                # app understanding at the target level
    engine.log                # append-only run log
    box.petiko.com/           # SUBDOMAIN — isolated hunt block
      state.json              # subdomain blackboard (surface/tested/candidates/confirmed)
      recon/                  # raw recon output (httpx/subfinder/katana dumps)
      evidence/               # PoC evidence files
    api.petiko.com/
      state.json  recon/  evidence/
    report.md                 # consolidated report (roll-up across subdomains)
```

- **Apex `state.json`** (whole-target): `scope` (in/out), `subdomains[]` (index +
  liveness + tech), cross-cutting `intel[]`, and a `confirmed` roll-up.
- **Subdomain `state.json`** (per host): `surface[]`, `tested[]`, `candidates[]`,
  `confirmed[]` for that host.
- The orchestrator runs `recon` at the apex (discovers subdomains → creates
  subfolders), then `rank → analyst → hunt → validate` **per in-scope subdomain**
  (apex `intel` shared), and `report` rolls up at the apex.

`targets/` is gitignored (per-program data, like the existing program folders).

---

## 4. Project skeleton

```
amaterasu/
└── agent/
    ├── __init__.py
    ├── config.py            # phases, default model, paths, budgets, provider id
    ├── blackboard.py        # two-level state.json (Apex + Subdomain); atomic save, dedup, resume
    ├── provider.py          # LLMProvider protocol + ClaudeCodeProvider (default) + FakeProvider
    ├── dispatch.py          # run_agent(role, slice, *, provider) -> dict; extract_json; ROE
    ├── scope_gate.py        # thin reuse of cbb/A3 scope_checker + scope-audit safety net
    ├── rank.py              # impact-first ordering of surface
    ├── analyst.py           # deterministic RAG step: C.query(tech+class) -> intel[]
    ├── recon.py             # adapt engine recon JS-mining + A3 runner recon tools
    ├── orchestrator.py      # the phase machine + CLI (amaterasu hunt / recon)
    ├── roles/               # refined agent prompts (markdown): recon, hunt, validate, report
    └── tests/
```

Each file has one job; the deterministic units (blackboard, rank, analyst,
dispatch parsing, scope) are pure-ish and fully unit-testable with fakes.

---

## 5. LLM provider abstraction (future decoupling)

So amaterasu can later run on a local LLM or another API (DeepSeek/OpenAI/Ollama)
without touching the orchestrator or agents:

```python
# provider.py
class LLMProvider(Protocol):
    def complete(self, prompt: str, *, model: str, max_turns: int,
                 timeout: int, tools_on: bool) -> str: ...

class ClaudeCodeProvider:      # default — `claude -p <prompt> --output-format json` headless
class FakeProvider:            # tests / --mock — returns canned/recorded responses
# future: DeepseekProvider, OpenAIProvider, OllamaProvider (same protocol)
```

`run_agent(role, blackboard_slice, *, provider)` depends only on the protocol.
The provider is selected by `config` / a `--provider` flag (default
`claude-code`). This mirrors the project's existing standalone-engine provider
cascade (ollama → groq → deepseek → claude). A4a ships only `ClaudeCodeProvider`
+ `FakeProvider`; adding others is a new class, zero orchestrator changes.

---

## 6. Blackboard (`blackboard.py`)

Adapted from engine `state.py`: atomic `state.json` write after every step
(Ctrl-C-safe, resumable, auditable), deterministic dedup on adds.

**Apex** `state.json`:
```json
{
  "name": "petiko.com", "phase": "recon", "created": "...",
  "scope": {"in": ["*.petiko.com"], "out": ["blog.petiko.com"]},
  "subdomains": [{"host": "box.petiko.com", "live": true,
                  "tech": ["nginx 1.18", "Grafana 8.3.0"], "status": "hunting"}],
  "intel": [{"target": "Grafana 8.3.0", "cve": "CVE-2021-43798",
             "source": "rag", "skill": "lfi-path-traversal", "tool": "nuclei",
             "note": "unauth path traversal"}],
  "confirmed": [ /* roll-up of confirmed findings across subdomains */ ]
}
```

**Subdomain** `state.json`:
```json
{
  "host": "box.petiko.com", "phase": "hunt",
  "surface": [{"url": "...", "param": "id", "vuln_class": "idor", "impact_tier": 2}],
  "tested":  [/* (url,param,class) keys already attempted */],
  "candidates": [{"vuln_class": "lfi", "url": "...", "poc": "...", "proof_note": ""}],
  "confirmed":  [{"vuln_class": "lfi", "severity": "high", "poc": "...", "evidence": "evidence/lfi-1.txt"}]
}
```

API: `Apex(target_dir)` + `Subdomain(apex, host)`; `add_subdomain`,
`add_intel`, `add_surface`, `mark_tested`, `add_candidate`, `confirm`,
`rollup()`; all dedup + atomic-save. `resume()` loads existing state.

---

## 7. Phase machine (`orchestrator.py`)

```
scope → recon → [ per in-scope subdomain: rank → analyst → hunt → validate ] → report
```

| Phase | Code / LLM | Behavior |
|---|---|---|
| **scope** | code | load program scope (A3 `scope_checker`); seed apex blackboard |
| **recon** | code + light LLM | A3 runner recon tools (subfinder/httpx/naabu) + engine JS-mining → subdomains + surface; scope-filter every discovery |
| **rank** | code | order a subdomain's `surface` by `impact_tier` (RCE→0 first) |
| **analyst** | **code** | for each ranked item / discovered tech, `C.query(tech + vuln_class, impact-first)` → write `intel[]` (cve/skill/tool/writeup). Zero LLM tokens. |
| **hunt** | **LLM** | `run_agent("hunt", slice)` — agent loads the A2 skill for `vuln_class` + reads `intel`, dispatches the A3 runner (with `--confirm` for active/exploit), returns `candidates[]` (raw PoC) |
| **validate** | LLM + code | `run_agent("validate", candidate)` + cbb `validate.py` 7-Question Gate; re-tests flaky signals (e.g. time-based SQLi twice); promotes to `confirmed[]` or kills |
| **report** | LLM + code | `run_agent("report", confirmed)` with the `report-writing` skill + deterministic assembly → `report.md` |

Budgets/loop control: `--max-hunts N`, `tested[]` dedup (never re-test the same
key), per-finding time cap, phase whitelist via `--phases`. The control flow is
deterministic code, so no agent loop can run away.

---

## 8. Safety (scope, defense-in-depth)

- **Pre-dispatch scope gate:** no `hunt`/`validate` agent is dispatched at an
  out-of-scope host; recon discoveries are scope-filtered before entering the
  blackboard (reuses A3 `scope_checker`, fail-closed).
- **ROE prompt:** every agent prompt is prefixed with rules of engagement (only
  in-scope hosts; no destructive actions: no writes/deletes, no spam, no DoS;
  if proof needs an out-of-scope/intrusive action, report with
  `proof_note` and DON'T perform it). Adapted from the engine ROE.
- **Post-PoC scope-audit (deterministic safety net):** after an agent returns,
  code extracts every host its PoC touched; any out-of-scope host → the finding
  is flagged `proof_note="out-of-scope action (NOT performed)"` and is NOT
  promoted to `confirmed`. Defense in depth beyond the prompt.
- **Tool aggression** is already gated by A3 (`safety: active|exploit` →
  `--confirm`); the hunt agent must pass confirmation through the runner.

---

## 9. CLI

```bash
amaterasu hunt <apex> --scope <program-dir>                  # full flow over targets/<apex>/
       [--max-hunts 8] [--model sonnet] [--mock]
```

- `--mock` — deterministic dry-run with `FakeProvider` + fake runner + fake
  `C.query`; runs the whole flow, no external effects (for flow testing).
- **Resume is automatic:** re-running over an existing `targets/<apex>/` reloads
  the blackboard, and the `tested[]` set + `confirmed[]` dedup mean already-done
  surface items are skipped — the run continues where it left off.
- `--phases` (run a subset) and `--provider` (pick a non-default LLM) are
  deferred to A4b; A4a ships `ClaudeCodeProvider` (default) + `FakeProvider`
  (`--mock`).

---

## 10. Testing (TDD)

- **`test_blackboard`** — apex/subdomain create; `add_surface`/`add_intel` dedup;
  atomic save; `resume()` reloads; `rollup()` aggregates confirmed.
- **`test_rank`** — impact-first ordering (tier 0 before tier 3).
- **`test_provider`** — `ClaudeCodeProvider` builds the right `claude -p` argv
  (subprocess mocked); `FakeProvider` returns canned text.
- **`test_dispatch`** — `run_agent` calls the injected provider + `extract_json`
  parses fenced ```json``` (last/fenced preferred); ROE is prepended.
- **`test_scope_gate`** — out-of-scope discovery filtered; `scope_audit` flags a
  PoC that touched an out-of-scope host.
- **`test_analyst`** — analyst calls a fake `C.query` and writes `intel[]` with
  cve/skill/tool from the hits.
- **`test_orchestrator_mock`** — end-to-end `--mock` over a tmp `targets/` tree
  with `FakeProvider` + fake runner + fake query → blackboard evolves
  scope→recon→…→report, a confirmed finding rolls up, no external calls made.

---

## 11. Non-goals (YAGNI / A4b)

- No MCP wiring (Burp/Caido/HackerOne) — A4b.
- No browser-use / vision — A4b.
- No Claude Code plugin packaging/install — A4b.
- No fine prompt-tuning of the specialized agents (A4a ships working, not
  polished, role prompts) — A4b.
- No new LLM providers beyond ClaudeCode + Fake (protocol is ready; classes come
  later).
- No autonomous scope expansion / OSINT beyond what recon needs (engine `osint`
  stays optional/off).

---

## 12. Open considerations

- **Apex vs subdomain loop granularity.** recon runs once at the apex; the
  rank→…→validate inner loop runs per in-scope subdomain. A single-host target
  (no subdomains) still gets one subdomain folder == the apex host, so the model
  is uniform.
- **Reuse vs fork of engine code.** A4a copies the engine modules into
  `amaterasu/agent/` and edits them (rather than importing across the hyphenated
  `Claude-BugHunter` dir, which isn't importable). The fork is intentional — the
  engine is the spec's starting point, not a runtime dependency.
- **`C.query` import.** analyst imports `amaterasu.rag.query.query` directly
  (deterministic, in-process) — no MCP round-trip for the internal RAG step;
  `rag_search` MCP (A4b) is for the hunt agent's own ad-hoc queries.
- **Provider response contract.** Agents must end with a fenced ```json``` block;
  `extract_json` tolerates prose around it. Non-JSON / malformed → the phase
  records a soft failure in the log and the orchestrator moves on (no crash).
- **targets/ vs existing program folders.** New runs use `targets/<apex>/`; the
  existing flat program folders (1win/, coinbase/, …) are untouched. A4b can add
  a migration/adapter if desired.
