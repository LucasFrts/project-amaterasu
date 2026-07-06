# Hunt-Drivable Arsenal — Design

**Date:** 2026-07-06
**Status:** Planned — implementation plan at `docs/superpowers/plans/2026-07-06-hunt-drivable-arsenal.md`
**Author:** amaterasu maintainers
**Split from:** `2026-07-06-hunt-confirm-or-die-reform-design.md` (W4 deferral). That
spec explicitly deferred this workstream: *"Drivable arsenal — DEFERRED to a
separate plan … Exposing the arsenal (`arsenal/runner.py`, which runs tools via
`docker exec`, NOT via MCP) to the hunt agent requires an MCP wrapper around the
runner — a distinct subsystem."* This is that subsystem.

> **Revision 2026-07-06 — aggressive-tool policy changed (authoritative: the plan).**
> This spec originally hard-gated aggressive tools behind a human
> `AMATERASU_ARSENAL_CONFIRM=1` opt-in (off by default). Per an explicit operator
> directive — *"be permissive AND secure: let the agent use aggressive tools with
> the right use, when needed"* — the policy is now **permissive-by-default with
> structural rails**: curated aggressive tools (sqlmap) are registered and callable
> by default, secured by (1) an **argument policy** that injects safe defaults and
> **refuses destructive flags** (`--os-shell`/`--dump-all`/`--file-write`/…),
> (2) a **required `justification`** argument that is audited per call
> (`arsenal_aggressive` event), (3) the runner's `requires_confirmation` gate as an
> independent second lock, and (4) an `AMATERASU_ARSENAL_SAFE_MODE=1` escape hatch
> that reverts to human-in-the-loop. Truly destructive tools (`msfconsole`,
> upload/file-write) stay hard-excluded from `EXPOSED`. Where the sections below
> still say "off by default / `AMATERASU_ARSENAL_CONFIRM`", the plan's policy
> supersedes them.

## Problem

In the last full run (`tiktok.com`, 2026-07-02→03) the hunt agent had exactly two
kinds of hands, and the 35-tool exploitation arsenal was **never used during a
hunt**:

- `mcp__burp__send_http1_request` — called **5,137 times**. Every probe was a
  hand-crafted HTTP request. The agent re-derived, byte by byte, work that a
  purpose-built tool (dalfox for XSS context, ffuf for content discovery, nuclei
  for a fingerprinted CVE, interactsh for a blind callback) does in one call.
- `mcp__rag__rag_search` — ad-hoc retrieval.

The arsenal tools that *did* run (httpx-fp, nuclei, katana, linkfinder, ffuf, gau,
leaklens, subfinder — visible in the run's `tool_run` events) all fired in the
**recon / fingerprint** phases, driven by the Python orchestrator's runner calls
— **not** by the hunt agent. The reason is structural, not a config oversight:

- The hunt agent's tools are wired as **MCP servers + an `--allowedTools`
  allowlist** passed to the provider subprocess. On the Claude path that is
  `claude -p … --mcp-config amaterasu-mcp.json --allowedTools …`
  (`agent/provider.py` `ClaudeCodeProvider.complete`, lines 70–108). On the
  default DeepSeek path the same `amaterasu-mcp.json` is bridged to function-calls
  by `agent/deepseek/mcp_bridge.py` `McpBridge`. The allowlist today is
  `DEFAULT_ALLOWED` (`agent/provider.py:35`): `Bash(curl/python3/jq)`,
  `mcp__rag__rag_search`, `mcp__hackerone__*`, `mcp__burp__*`. No arsenal.
- The arsenal runs through `arsenal/runner.py` `run_tool(...)`, a **Python API**
  that execs each tool via `docker exec <arsenal-container>`
  (`_default_exec`/`exec_with_timeout`). It is **not** an MCP server. There is no
  Python-side bridge letting the agent subprocess reach the runner.

So the A1–A3 arsenal investment (61 capability clusters, 35 curated tools behind a
scope-safe runner) is **disconnected from where impact is actually found** — the
hunt loop. The agent hand-crafts 5,137 requests instead of driving a scanner that
would confirm or expand a lead in one shot.

## Goals / Non-Goals

**North star:** the hunt agent can invoke a **curated subset** of the arsenal
through MCP — scope-safe, egress-covered, output-bounded — so it drives a
purpose-built tool to confirm or expand a specific lead instead of hand-crafting
every HTTP request.

**Goals**

1. A new MCP server (`arsenal-mcp`) exposes a curated arsenal subset as MCP tools,
   each routing **back through `arsenal/runner.py` `run_tool`** so the three
   deterministic safety layers, the `--confirm` gate, and egress threading are
   preserved unchanged.
2. The hunt agent's `--allowedTools` is extended so it can call the curated tools
   on both provider paths (Claude and DeepSeek).
3. Tool output is **bounded in the server** so a big nuclei/ffuf dump cannot
   balloon the hunt transcript — the bound must not depend on the agent-loop cap
   (which only the DeepSeek path applies).
4. An arsenal result is **attachable as the `response` evidence** a `confirmed`
   verdict needs (feeds the confirm-or-die reform's `proof_check`).

**Non-Goals**

- **Not replacing Burp** for HTTP probing. Burp stays the primary auditable
  request path; the arsenal is for *tool-shaped* work (scan/fuzz/confirm) Burp
  can't do in one call.
- **Not exposing destructive/aggressive tools without `--confirm`.** sqlmap,
  msfconsole, fuxploider keep their `requires_confirmation` gate; the wrapper
  never auto-confirms them.
- **Not exposing the whole catalog.** Recon/surface-discovery tools
  (subfinder, amass, dnsx, naabu, gau, s3scanner, cloud_enum, cloud-recon,
  dnsreaper, origin-ip-unmask, leaklens, httpx/httpx-fp) stay orchestrator-driven
  — the agent doesn't re-run recon mid-hunt.
- **Not touching the confirm-or-die core** (the verdict gate, `proof_check`,
  compaction, coverage). This workstream *feeds* that gate; it does not modify it.
- **Not touching the runner, scope gate, egress layer, or arsenal container
  plumbing.** The wrapper is a thin, read-through adapter.

## Design

### The wrapper: `arsenal-mcp`, a FastMCP server over `run_tool`

A new server at `agent/mcp/arsenal_mcp_server.py` (module
`amaterasu.agent.mcp.arsenal_mcp_server`), modeled on `rag/mcp_server.py`
(`FastMCP("amaterasu-rag")` + `@mcp.tool()` + `mcp.run()`). It registers in
`agent/mcp/amaterasu-mcp.json` alongside `rag`, `hackerone`, `burp`:

```json
"arsenal": { "command": "python3",
             "args": ["-m", "amaterasu.agent.mcp.arsenal_mcp_server"] }
```

Every exposed MCP tool calls a single internal helper that routes to the runner:

```python
from amaterasu.arsenal.runner import run_tool, resolve_egress

def _run(name, target, args):
    res = run_tool(name, target, tuple(args or ()),
                   scope_file=os.environ["AMATERASU_SCOPE_FILE"],  # fail-closed
                   confirm=_confirm_allowed(name),
                   egress=resolve_egress(None))                    # inherit run tier
    return _summarize(name, res)   # bounded, structured (see "Output bounding")
```

`run_tool` is the **only** path to a tool; the wrapper adds no exec of its own.
That is what keeps all safety invariants intact for free.

### Tool-schema decision: **per-tool MCP tools, generated from a curated table**

Two candidate shapes:

- **Generic** — one MCP tool `run_arsenal_tool(name, target, args)`. Minimal, DRY,
  the runner's `tools.yaml` registry is the single source of truth. **But** (a)
  `--allowedTools` can only allow/deny the *single* generic tool, so the
  curation + the aggressive-tool boundary would live only in wrapper code with
  **no CLI-level backstop** — you can't drop `sqlmap` from the allowlist if it's
  hidden behind one generic name; (b) the LLM gets no per-tool description or arg
  guidance and must know every tool's flag conventions; (c) a raw
  name+args passthrough is the easiest place to smuggle unexpected args.
- **Per-tool** — one MCP tool per curated tool (`arsenal_nuclei`,
  `arsenal_dalfox`, …), each with a tailored description + param schema. The LLM
  sees exactly what each does; `--allowedTools` can allowlist a subset by name;
  aggressive tools can be excluded at the CLI layer. Cost: a schema per tool.

**Decision: per-tool, but generated from one in-server curated table** so routing
stays DRY. A small `EXPOSED` table (`name → {description, arg_schema, aggressive}`)
drives a loop that registers one `@mcp.tool()` per entry, each body calling the
shared `_run(name, …)`. This gives per-tool discoverability **and** per-tool
CLI-level allowlisting (the safety win) while keeping a single runner call site
(the DRY win). It also keeps curation as **explicit deterministic data** (a table
in code), matching amaterasu's "deterministic code wherever possible" rule — the
exposed set is auditable at a glance, not implied by whatever `tools.yaml`
happens to contain. Rejected: pure-generic (loses the CLI allowlist backstop),
pure hand-written-per-tool (duplicates the runner call N times).

### The three safety layers stay intact (each is preserved by construction)

1. **Pre-dispatch scope gate (fail-closed).** `_run` passes
   `scope_file=os.environ["AMATERASU_SCOPE_FILE"]` into `run_tool`. `run_tool`
   already enforces `if tool.get("scope_required", True): if not target or not
   scope_check(target, scope_file): return … exit 126, scope_ok=False, ran=False`
   (runner.py:156–162), and `_default_scope_check` returns `False` when the scope
   file yields no domains (runner.py:91–95) — **fail-closed with no scope**.
   *Required orchestrator change:* the orchestrator today exports
   `os.environ["AMATERASU_EGRESS"] = args.egress` (orchestrator.py:871) but **not**
   the scope file. It must also export
   `os.environ["AMATERASU_SCOPE_FILE"] = args.scope` so the MCP subprocess (which
   inherits the orchestrator's env, on both the Claude-CLI and mcp_bridge spawn
   paths) can fail-closed. If the var is unset the wrapper refuses the call (no
   scope → deny), never runs bare.
   *Second backstop (DeepSeek path only):* `ToolExecutor._deny` runs
   `scope_audit(json.dumps(args), gate)` on the MCP args **before** the call
   (`agent/deepseek/tools.py:140–144`), so an out-of-scope target in the args is
   caught at the bridge too. The Claude path lacks this bridge audit — which is
   exactly why the scope gate must live in the wrapper/runner, not in the bridge.
2. **Rules of engagement.** Unchanged. Every hunt prompt is already prefixed with
   `build_roe(in_scope)` (`agent/dispatch.py:10–28`): scope hosts + "NO
   destructive actions". The curated set is chosen to respect it (no writes/DoS
   tools in the default allowlist; aggressive tools confirm-gated).
3. **Post-PoC scope audit.** Unchanged and still applies: a finding whose PoC
   touched an out-of-scope host is not promoted. An arsenal tool cannot reach an
   out-of-scope host in the first place (layer 1), and its result text flows
   through the same post-PoC audit as any other evidence.

**`--confirm` gate (aggressive tools).** `run_tool` refuses a
`requires_confirmation` tool unless `confirm=True` (runner.py:164–167, exit 125).
The wrapper's `_confirm_allowed(name)` returns `True` **only** for the
`requires_confirmation=false` tools; for aggressive tools it returns `False`
unless the run was launched with an explicit opt-in
(`AMATERASU_ARSENAL_CONFIRM=1`, off by default). So an un-opted run gets the
runner's 125 refusal string back as the tool result — the confirm boundary holds
without a human in the loop, and the agent sees *why* it was refused.

**Egress threading.** `_run` passes `egress=resolve_egress(None)`, which reads
`AMATERASU_EGRESS` (already exported by the orchestrator, orchestrator.py:871) and
falls back to `"off"` (runner.py:50–54). `run_tool` then refuses `"off"` against a
real target because the wrapper never passes `allow_bare` (runner.py:171–175). So
the wrapper inherits the run's egress tier (proxy/direct) and **cannot** leak the
bare host IP.

### Output bounding — **must live in the server** (real constraint)

The agent-loop cap `cap_observation` (`TOOL_OBS_CAP_BYTES=2048`, head 1400 / tail
400; `agent/deepseek/tools.py:15–30`, applied in `ToolExecutor.execute`) runs
**only on the DeepSeek path**. The **Claude path** (`--provider claude-code`)
passes MCP results straight into the `claude -p` subprocess transcript with **no
cap**. A `nuclei`/`ffuf`/`katana` dump is easily tens of KB. Therefore the bound
**cannot** rely on the agent loop — it must be applied inside the wrapper before
`_summarize` returns.

The wrapper's `_summarize(name, res: ToolResult)` returns a **bounded, structured**
result rather than raw `res.stdout`:

- **Structured head:** `{tool, exit_code, ran, scope_ok, duration_s}` +, for
  scanners that emit line-per-finding (nuclei, dalfox, ffuf), a parsed
  count + the top-N matched lines (template id / reflected param / status+path).
  This is both smaller and more useful as evidence than the raw dump.
- **Bounded raw tail:** the remaining stdout passed through the same head/tail
  cap logic as `cap_observation` (reuse the function; identical byte budget and
  "re-run with a filter to see more" marker), so the invariant is one shared
  bound across both providers.

Net: one big scan cannot balloon the transcript on *either* provider, and the
DeepSeek path's `ToolExecutor` cap becomes a redundant second bound rather than
the only one.

### Registration + allowlist extension

- `amaterasu-mcp.json` gains the `arsenal` server (above).
- `DEFAULT_ALLOWED` (`agent/provider.py:35`) gains the curated tool names,
  e.g. `mcp__arsenal__arsenal_nuclei`, `…_dalfox`, `…_ffuf`, … The aggressive
  `mcp__arsenal__arsenal_sqlmap` is added to the allowlist **only** when
  `AMATERASU_ARSENAL_CONFIRM=1` (mirrors how the Burp tools are filtered out of
  `allowed` unless `pf["burp"] == "on"`, orchestrator.py:907–908). Default runs
  never see it.
- No provider code change beyond the list: both `ClaudeCodeProvider` (passes the
  list to `--allowedTools`) and the DeepSeek `McpBridge` (registers every tool the
  server advertises via `tools/list`) already consume whatever the bundle
  exposes.

## Which tools to expose (the curated subset + justification)

Chosen from the 34-tool `tools.yaml` catalog for the test *"would a hunt agent
drive this to confirm or expand a **specific** lead?"* — not bulk recon.

**Confirm-a-lead (turn a hypothesis into machine evidence):**

| Tool | safety | confirm | Why the hunt agent drives it |
|---|---|---|---|
| `nuclei` | passive | no | Targeted CVE/template check on one URL — confirms a fingerprinted CVE lead and returns a matched-template line as proof. |
| `dalfox` | active | no | XSS confirmation on a specific param/URL — turns an XSS hypothesis into a confirmed reflection/context. |
| `xsstrike` | active | no | Alt XSS fuzzer for WAF/context cases dalfox misses. |
| `byp4xx` | active | no | 403/401 bypass on a specific forbidden path — auth-bypass lead confirmation. |
| `jwt_tool` | active | no | JWT analysis/attacks on a captured token — auth-bypass / ATO. |
| `interactsh-client` | passive | no | OOB callback listener — the canonical deterministic proof for **blind** SSRF/RCE/XXE ("did my payload call back"). |
| `response-differ` | passive | no | Baseline-vs-payload comparator (status/len/time/similarity) — deterministic diff proof for many classes. |
| `sspp-probe` | active | no | Server-side prototype-pollution probe (status-510/behavioral tell). |
| `cspt-finder` | active | no | Client-side path-traversal reflection finder. |
| `sqlmap` | active | **yes** | SQLi confirmation/exploitation on a specific injectable param — exposed **behind `--confirm`**, off the default allowlist. |

**Expand-a-lead (grow one host's surface when a lead points somewhere):**

| Tool | safety | confirm | Why |
|---|---|---|---|
| `ffuf` | active | no | Content/endpoint discovery on a promising path. |
| `katana` | passive | no | Crawl one app to enumerate endpoints/params for a lead. |
| `arjun` | active | no | Hidden-parameter discovery on a specific endpoint — feeds IDOR/injection. |
| `linkfinder` | passive | no | Extract endpoints from a specific JS file the agent found. |

**Deliberately excluded** (with reason): all recon/surface tools
(subfinder, amass, dnsx, naabu, gau, s3scanner, cloud_enum, cloud-recon,
dnsreaper, origin-ip-unmask, leaklens, httpx/httpx-fp) — orchestrator-driven,
not re-run mid-hunt; `msfconsole` — post-exploit, needs a resource file, out of
web-bb scope; `fuxploider`/`multipart-mutator` — upload/file-write shaped, defer
(add later behind `--confirm` if a real upload lead recurs). The
`h1-idor-scanner`/`h1-oauth-tester`/`h1-race`/`zero-day-fuzzer` helpers are a
plausible **second tranche** — held back until the core set is proven, to keep the
first allowlist tight (respects the "never widen on first run" memory rule).

## Data Flow

```
hunt agent (Claude -p  OR  DeepSeek loop)
   │  calls  mcp__arsenal__arsenal_<tool>(target, args)
   ▼
arsenal-mcp server  (agent/mcp/arsenal_mcp_server.py)
   │  _confirm_allowed(name) + resolve_egress(None) + AMATERASU_SCOPE_FILE
   ▼
arsenal/runner.py  run_tool(name, target, args, scope_file, confirm, egress)
   │  ├─ scope gate (fail-closed)      → out-of-scope? exit 126, ran=False
   │  ├─ requires_confirmation gate    → aggressive w/o confirm? exit 125
   │  └─ egress plan (off→refuse bare) → EgressError? exit 126
   ▼
docker exec <arsenal-container>  (via exec_with_timeout / _default_exec)
   ▼
ToolResult(stdout, exit_code, scope_ok, ran, …)
   ▼
_summarize()  → structured head + head/tail-capped raw  (bounded IN SERVER)
   ▼
back to the agent transcript (DeepSeek: ToolExecutor cap = redundant 2nd bound)
```

## Risks & Mitigations

- **Scope bypass** → the wrapper never execs; it only calls `run_tool` with
  `scope_file`, whose gate is fail-closed and already covered by the runner's
  scope-gate tests. Missing `AMATERASU_SCOPE_FILE` → wrapper refuses (deny), never
  runs bare. DeepSeek path adds the `ToolExecutor._deny` args-audit as a second
  check.
- **Aggressive-tool misuse** → sqlmap/msfconsole keep `requires_confirmation`;
  `_confirm_allowed` returns `True` only for non-aggressive tools; sqlmap is off
  the default `--allowedTools` unless `AMATERASU_ARSENAL_CONFIRM=1`. Two
  independent gates (allowlist + runner confirm) must both open.
- **Output bloat** → bounded in `_summarize` (structured head + shared head/tail
  cap), so the bound holds on the Claude path too, not just DeepSeek. Telemetry
  keeps the original length (as `ToolExecutor` already does) so truncation stays
  visible in `cost_report`.
- **Egress leakage** → `resolve_egress(None)` inherits the run tier; `off` against
  a real target is refused (no `allow_bare`). The wrapper cannot downgrade egress.
- **Container down** → `run_tool` execs via `docker exec`; a down container yields
  a non-zero `ToolResult` the wrapper surfaces as an error string (the agent
  reacts / falls back to Burp). The orchestrator already calls
  `ensure_container(args.egress)` before hunting (orchestrator.py:894), so the
  container is normally up for the whole run.
- **Tool latency stalls a lap** → per-tool `timeout` in `tools.yaml` (e.g. nuclei
  360s, runner.py:188) caps a single call; a lap's overall turn budget still
  bounds how many the agent chains.

## Interaction with the confirm-or-die reform (ordering dependency)

This workstream **feeds** the confirm-or-die reform, and depends on it landing
first:

- That reform's `confirmed` verdict requires an attached **`request` + `response`**
  that a deterministic `proof_check` verifies against the response (its W2). An
  arsenal tool result is exactly the kind of machine-produced `response` that
  gate wants — an `interactsh-client` OOB callback (deterministic blind-class
  proof), a `nuclei` matched-template line, a `dalfox` confirmed reflection, a
  `response-differ` diff. So an arsenal result becomes a first-class **evidence
  source** for a `confirmed` verdict, stronger than the agent's self-reported
  Burp transcript.
- **Ordering: confirm-or-die W1→W2 lands first.** It defines the verdict schema
  and the `proof_check` contract that arsenal evidence plugs into. Building the
  wrapper before that contract exists would leave the richer evidence with no gate
  to consume it. Concretely: after W2, add an arsenal-aware branch so a tool
  result attached to a `confirmed` verdict is run through `proof_check` (e.g.
  interactsh callback present → marker satisfied). That branch is a small addition
  *to this plan*, gated on W2's `proof_check` existing.

## Rollout / Ordering

1. Land confirm-or-die W1→W2 (separate plan) — defines `proof_check`.
2. Build `arsenal-mcp` server + `EXPOSED` table (non-aggressive set only),
   register in `amaterasu-mcp.json`, export `AMATERASU_SCOPE_FILE` from the
   orchestrator, extend `DEFAULT_ALLOWED`. Unit-test scope/confirm/egress/bound in
   isolation (no live container).
3. `--mock` end-to-end + a small live tiktok-core slice to confirm the agent
   actually drives a curated tool and the result feeds a verdict.
4. Add the sqlmap-behind-`AMATERASU_ARSENAL_CONFIRM` path and the `proof_check`
   attachment branch.
5. (Later) second tranche: `h1-*` helpers, upload tools — only on request.

## Success Criteria (measurable)

1. A hunt agent invokes `mcp__arsenal__arsenal_<tool>` at least once on a live
   tiktok-core slice (visible as a `tool_call` event with an `mcp__arsenal__`
   name) — proving the arsenal is reachable from the hunt loop, which it never was
   in the 2026-07-02 run.
2. An arsenal MCP call against an **out-of-scope** target is refused exactly as a
   direct `run_tool` call (exit 126, `scope_ok=False`, `ran=False`) — same
   assertion as the reform spec's W4 test (c).
3. An aggressive tool (`sqlmap`) is **unavailable** on a default run (not in
   `--allowedTools`) and refused by the runner (exit 125) if forced without
   `AMATERASU_ARSENAL_CONFIRM=1`.
4. A large scanner result (nuclei/ffuf) returned to the agent is **bounded on both
   providers** — its transcript contribution ≤ the shared head/tail budget, with
   the full length preserved in telemetry.
5. At least one `confirmed` verdict on a live slice carries an **arsenal-produced
   `response`** (e.g. interactsh callback / nuclei match) that passes `proof_check`
   — arsenal evidence closing a lead the agent could not close by hand-crafted
   Burp requests alone.
6. Mean `mcp__burp__send_http1_request` calls per confirmed lead **drops** vs the
   5,137-call baseline (fewer hand-crafted requests because a tool did the work).
