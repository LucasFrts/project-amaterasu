# Capability Registry + MCP Layer — Design Spec

**Date:** 2026-08-29
**Roadmap parent:** `docs/superpowers/specs/2026-08-29-ecosystem-evolution-roadmap.md` (Group D)
**Supersedes-in-part:** `docs/superpowers/specs/2026-08-29-hackbot-toolkit-direction-design.md`
**Status:** approved-for-planning (pending final user sign-off on this file)

## Context

Group D asked how amaterasu becomes more "hackbot" — agent-driven — and less
locked into a fixed pipeline. A first attempt (the superseded spec above)
tried to decompose `orchestrator.py`'s phase machine directly; implementation
was started (`docs/superpowers/plans/2026-08-29-phase-extraction-part1.md`,
Task 1 committed on branch `fix/phase-extraction-part1`) and then aborted —
reading `hunt`'s actual code showed it isn't a clean sequential block, and
mid-execution the user stepped back to reconsider the goal itself rather than
push through that refactor.

The real ask, clarified in this session: two consumers currently can't
freely direct amaterasu's full capability surface —

1. **The autonomous CLI** (`orchestrator.py`, no human in the loop) is a
   fixed phase machine. It cannot be told "just hunt this host" without
   running the whole sequence, and it cannot pick tools dynamically.
2. **The interactive Claude Code session** (`/amaterasu-hunt` and friends)
   is, in principle, already a free agent loop — but it doesn't have full
   visibility into amaterasu's own capability surface. It only sees
   whatever a given command/skill scripts for it; it doesn't have a single
   place to ask "what can amaterasu do, and how do I invoke it" across all
   66+ skills, 61 arsenal capability clusters, 11 hunt personas, and the
   pipeline itself.

Both problems share one root cause: amaterasu's capabilities live in four
disconnected places (`arsenal/manifest.yaml`, `skills/*/SKILL.md`,
`agent/roles/*.md`, and `orchestrator.py`'s hardcoded phase sequence), each
with its own access pattern, and nothing lets an agent (human-driven or
autonomous) enumerate and invoke them uniformly.

This spec builds the shared foundation both problems need: a single
capability registry, exposed over MCP. It does **not** build the autonomous
agent loop itself (Part B of the roadmap discussion) — that follow-up spec
depends on this one existing first, per the user's explicit ordering
decision (A before B).

## Goals

- One place (`agent/capabilities.py`) that knows every capability amaterasu
  offers: arsenal tools, skills (as consultable knowledge, not actions),
  hunt personas/sub-agents, and the full pipeline as one opaque unit.
- One MCP server (`capabilities`) any client — the interactive Claude Code
  session today, an autonomous agent loop later — can call to list and
  invoke capabilities, instead of needing separate knowledge of
  `arsenal.runner`, `dispatch.run_agent`, skill file layout, and CLI flags.
- Zero duplication of safety logic — the registry is a router, not a new
  gate. Every capability it can invoke already enforces scope/RoE/fail-closed
  in its existing backend; the registry does not re-implement or weaken any
  of it.
- Zero change to `orchestrator.py` — the pipeline keeps working exactly as
  it does today; this spec is additive.

## Non-goals

- No autonomous agent loop (Part B) — that is the next spec, built on top of
  this one.
- No phase-level extraction of `orchestrator.py` (the aborted Part 1 work).
  The pipeline is exposed as ONE capability (`full_hunt`, the existing CLI,
  unchanged) — not decomposed into callable phases. If a future need
  justifies phase-level granularity, that is its own spec, informed by what
  Part 1's abort already taught about `hunt`'s real coupling.
- No new LLM phase, no change to `config.py`'s per-phase model map.
- No change to `scope_gate.py`, the RoE prefix, or the post-PoC audit.
- Skills are exposed as **knowledge to consult**, not actions to execute —
  `invoke_capability` on a skill-kind capability returns the skill's content
  for the caller's own reasoning; it does not run anything.

## Architecture

### Component 1 — `agent/capabilities.py` (the registry)

```python
@dataclass
class Capability:
    id: str
    kind: str            # "arsenal_tool" | "skill" | "persona" | "pipeline"
    category: str
    vuln_class: str | None
    description: str
    required_args: list[str]

def list_capabilities(*, kind: str | None = None,
                      vuln_class: str | None = None) -> list[Capability]: ...

def invoke_capability(cap_id: str, *, target: str, in_scope: list[str],
                      args: dict, **backend_kwargs) -> dict: ...
```

Four loaders build the registry, each reading an existing source
unchanged:

- **`_load_arsenal_capabilities()`** — **correction made 2026-08-29, before
  planning:** the initial draft of this spec assumed `arsenal/manifest.yaml`
  was the tool registry; reading the actual files during this session showed
  it is not. `arsenal/manifest.yaml` is a curation *audit trail* (61 asset
  clusters → `adopt`/`merge`/`drop` decisions, each `target:` pointing at a
  `skills/` directory) — it already materialized into `skills/`, which
  `_load_skill_capabilities()` below covers. The real *runnable*-tool
  registry is `arsenal/tools.yaml` (42 entries today: `subfinder`, `httpx`,
  `sqlmap`, `nuclei`, etc.), loaded via `arsenal.registry.load_registry()`.
  Each entry has `name, category, safety (passive|active|exploit),
  requires_confirmation, when_to_use, what_for, avoid_when` — this loader
  reads that file. `invoke` routes to `arsenal.runner.run_tool(tool_name=...,
  target=..., scope_file=..., confirm=...)` — the existing signature,
  unchanged; an `exploit`-safety tool with `requires_confirmation: true`
  still requires the caller to pass `confirm=True` explicitly, exactly as
  `run_tool` already enforces — the registry adds no new confirm bypass.
- **`_load_skill_capabilities()`** — **second correction, made 2026-08-29
  during implementation:** the initial draft assumed `skills/` at repo root
  was the source directory — it was tested from a checkout where `./install.sh`
  had already run, which symlinks each `arsenal/skills/<name>` into a
  root-level `skills/<name>` (per `plugin/assemble.py`'s installable-layout
  step) — a generated, gitignored convenience, not the tracked source. A
  fresh worktree checkout has no `skills/` at all. The real source is
  `arsenal/skills/`, already named by `agent.config.SKILLS_DIR` and already
  used by `agent/personas.py` (`load_skill`, reused below) — this loader
  uses that same constant, not a literal `"skills"` path. Parses
  `arsenal/skills/*/SKILL.md` frontmatter
  (66+ skills, the materialized output of the manifest's curation). This is
  nearly free: skills already carry `capability_id`, `category`,
  `vuln_class`, and `description` fields in their frontmatter (verified
  against `skills/account-takeover/SKILL.md`, `skills/ai-llm-hunting/SKILL.md`
  — the field names already match this registry's shape almost exactly).
  `invoke` on a skill capability returns the skill body text — no side
  effects, no scope check needed (reading a skill touches no target).
- **`_load_persona_capabilities()`** — reads `agent/roles/*.md` (12 files on
  disk today: `auth_hunt, cve-analyst, explore, hunt, recon,
  recon_strategist, report, senior, strategist, triage, triage_batch,
  validate`; CLAUDE.md's Layout Notes says "11 roles" — a pre-existing
  one-off drift in the docs, not something this spec fixes). `invoke` routes to
  `dispatch.run_agent(role=..., body=..., in_scope=..., provider=...)` — the
  existing signature, unchanged; `in_scope` flows straight through.
  **Note:** `agent/roles/*.md` frontmatter is inconsistent today (some have
  `name:`/`role:`, some have neither) — this loader normalizes on the
  filename stem as `id` when frontmatter lacks one, rather than requiring a
  frontmatter change across 11 files as a prerequisite.
- **`_load_pipeline_capability()`** — exactly ONE entry, `id="full_hunt"`,
  whose `invoke` shells the existing CLI unchanged:
  `python3 -m amaterasu.agent.orchestrator <target> --scope <dir> [...]`.
  This is the "run the whole pipeline" escape hatch — no orchestrator.py
  change, no phase decomposition.

`list_capabilities()` concatenates all four loaders' output (cached per
process — the manifest/skills/roles don't change mid-run). `invoke_capability`
dispatches on `kind` to the matching loader's `invoke` function.

### Component 2 — `agent/mcp/capabilities_mcp_server.py`

A new MCP server with two tools:

- `list_capabilities(kind?, vuln_class?)` → JSON array of `Capability`
  (id, kind, category, vuln_class, description, required_args) — the
  caller's menu.
- `invoke_capability(id, target, in_scope, args?)` → JSON result from
  whichever backend the registry routed to.

Registered in `agent/mcp/amaterasu-mcp.json` as `capabilities`, alongside
the existing `rag`, `hackerone`, `burp`, `arsenal`, `replay`, `memory`,
`chrome` entries — an 8th server, same shape as the other 7.

## Data flow

```
Caller (interactive Claude Code session today; an autonomous
        agent loop, once Part B exists)
  │
  ├─ list_capabilities(kind="arsenal_tool", category="fuzz")
  │     → agent/capabilities.py → arsenal/tools.yaml (read-only, via
  │       arsenal.registry.load_registry())
  │     → [{"id": "ffuf", "kind": "arsenal_tool", ...}, ...]
  │
  └─ invoke_capability("ffuf", target="api.example.com",
                       in_scope=["*.example.com"], args={...})
        → agent/capabilities.py routes by kind
        → arsenal.runner.run_tool("ffuf", "api.example.com",
                                  scope_file=..., ...)
        → same fail-closed scope check run_tool already has
        → ToolResult back to caller, unchanged shape
```

## Safety

The registry never makes a scope decision itself — it is a lookup table
plus a dispatch `if/elif` on `kind`. Every `invoke` path calls a backend
that already fail-closes on scope (`arsenal.runner.run_tool`'s
`scope_check`, `dispatch.run_agent`'s RoE-prefixed prompt + the scope gate
enforced by whatever calls it, the CLI's own `ScopeGate`). `invoke_capability`
requires `in_scope` as a mandatory keyword argument with no default — a
caller cannot invoke anything without explicitly stating scope, and that
scope value is passed through unmodified to the backend, never
widened/narrowed/defaulted by the registry.

## Testing

- **Loader tests** (`agent/tests/test_capabilities.py`, new): given a real
  (or fixture) `arsenal/tools.yaml`, `skills/` dir, and `agent/roles/` dir,
  `list_capabilities()` returns the expected count/shape per kind — e.g.
  exactly as many `arsenal_tool` entries as `arsenal/tools.yaml` has `tools`
  rows (42 today), exactly one `pipeline` entry.
- **Routing tests**: `invoke_capability` with a fake/injected backend
  (mirroring the existing `FakeProvider`/injected-`runner_fn` pattern used
  throughout `agent/tests/`) confirms the right backend function is called
  with the right arguments for each `kind` — no real subprocess/LLM call in
  unit tests.
- **Safety test**: `invoke_capability` without `in_scope` raises (a required
  kwarg, not silently permissive) — a one-line regression guard against the
  registry ever growing a permissive default.

## Alternatives considered

- **Approach 1 (MCP server directly over the four existing sources, no
  registry file)** — rejected: the MCP server would duplicate the same
  loading/routing logic the registry needs anyway, with no reuse path for
  `plugin/assemble.py` or a future autonomous loop. Same effort as Approach
  3, worse reuse.
- **Approach 2 (one slash-command per capability cluster)** — rejected:
  doesn't scale past a handful of commands (61 arsenal clusters alone), and
  every new arsenal/skill addition would need a matching command added by
  hand.

## Risks

- `agent/roles/*.md` frontmatter inconsistency (Component 1) is real but
  low-risk — the loader falls back to filename stem, no repo-wide file edit
  required as a prerequisite.
- Manifest/skills/roles are read at process start and cached; if any of the
  three sources changes on disk mid-process (unlikely — they're static
  content, not runtime state), the registry won't see the update until
  restart. Acceptable — matches how `arsenal.runner.load_registry()` and the
  RAG index already behave (load-once, rebuild explicitly).

## Self-review

- **Placeholder scan:** every component names its exact file, function
  signature, and backend it routes to — verified against real code read
  during this session (`dispatch.run_agent`, `arsenal.runner.run_tool`
  signatures; real `SKILL.md` frontmatter fields; real `agent/roles/`
  listing). ✅
- **Internal consistency:** Non-goals explicitly rules out what the
  superseded spec attempted (phase extraction) and states why (the abort's
  lesson about `hunt`'s coupling) rather than silently dropping it. ✅
- **Scope check:** single coherent addition (one new file + one new MCP
  server + registration), no further decomposition needed. ✅
- **Ambiguity check:** "capability" is given one concrete shape
  (`id, kind, category, vuln_class, description, required_args`) used
  identically across all four loaders — no loader invents its own shape. ✅

## Next step

User review of this file, then `superpowers:writing-plans` for
Component 1 (`agent/capabilities.py` + its tests) first — Component 2 (the
MCP server) is a thin wrapper that depends on Component 1 existing, so it is
Task N (after the four loaders) of that plan, not a separate plan.
