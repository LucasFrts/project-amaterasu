# amaterasu — DeepSeek Provider & Self-Owned Agentic Loop

**Date:** 2026-06-26
**Status:** Design approved, pending spec review
**Goal:** Decouple the hunt pipeline from the `claude` CLI by adding a DeepSeek-backed
provider that owns its own tool-calling loop. Cut token cost ~order-of-magnitude,
gain autonomy, enable more iterations and wider surface coverage.

---

## 1. Motivation

Today every LLM phase shells out to `claude -p` (`agent/provider.py:ClaudeCodeProvider`).
That CLI internally runs the whole agentic loop — think → call tool (Bash curl /
burp / rag_search) → observe → repeat up to `--max-turns` — and the orchestrator
only ever sees the final JSON. Claude tokens are expensive, which caps how many
iterations we can afford per engagement.

DeepSeek V4 is OpenAI-API-compatible, supports tool-calling and JSON output, and is
~10–60× cheaper per token (see §7). Decoupling to DeepSeek means **reimplementing the
agentic loop ourselves**, because a plain chat-completion endpoint does not run the
tool loop for us.

The `LLMProvider` Protocol (`agent/provider.py`) is already a clean seam: all external
deps are injectable (this is why `--mock` and deterministic tests work). We add a new
provider behind that same Protocol — non-destructive.

---

## 2. Scope

**In scope (v1):**
- New `DeepSeekProvider` implementing `LLMProvider.complete()`, owning a thin
  homegrown agentic loop (no agent framework).
- Full MCP parity via a generic MCP bridge: `rag`, `hackerone`, `burp`, `caido`
  servers from `agent/mcp/amaterasu-mcp.json` exposed as DeepSeek function-calls.
- A scope-gated `shell` tool (curl / python3 / jq) + browser-use, executed by us.
- Per-phase DeepSeek model map (flash / pro) + staged thinking mode.
- Error mapping (429 / 402 / auth) so usage/limit failures never leak into a report.
- `--provider {deepseek,claude-code}` flag; **deepseek is the default**.
- Deterministic tests via a `FakeDeepSeekClient`; `--mock` preserved.

**Out of scope (v1):**
- Removing `ClaudeCodeProvider` (kept selectable).
- Streaming responses (non-stream is sufficient; SDK handles keep-alive).
- `user_id` isolation, FIM completion, Anthropic-format base_url.

---

## 3. Architecture & components

New package `agent/deepseek/` (sibling of `agent/mcp/`):

| File | Responsibility |
|---|---|
| `provider.py` (`DeepSeekProvider`) | Implements `LLMProvider.complete()`. Holds the OpenAI client (`base_url=https://api.deepseek.com`, key from `DEEPSEEK_API_KEY`). Maps errors to empty-result. Delegates the loop to `agent_loop`. |
| `agent_loop.py` | The think→tool→observe→repeat loop (~200 lines). Honors `max_turns` and `timeout`. Terminates on a final fenced ```json``` block (same contract `dispatch.extract_json` already parses). Carries `reasoning_content` across tool-call turns (required by DeepSeek thinking mode). |
| `mcp_bridge.py` | Generic MCP client. Spawns servers from `amaterasu-mcp.json` over **stdio** (all four — rag/hackerone via python3, burp via `java -jar`, caido via npx; burp's `--sse-url` is the jar's own upstream to Burp, not our transport), lists their tools, converts each to a DeepSeek function-call schema namespaced `mcp__<server>__<tool>`. Skips any server whose command/env is missing (e.g. `BURP_MCP_JAR` unset) and logs a degraded notice rather than failing the run. |
| `tools.py` | The scope-gated `shell` tool (curl / python3 / jq) and browser-use runner. **Every** tool call routes through `scope_gate` before exec — fail-closed. Dispatches `mcp__*` calls to `mcp_bridge`. |

`ClaudeCodeProvider` is untouched. `provider.py:DEFAULT_ALLOWED` and the `tools_on`
flag are reused to decide which function-call tools the loop is allowed to offer.

---

## 4. Model map & thinking mode (`config.py`)

DeepSeek exposes two V4 models; thinking is a **per-request flag**, not a separate id,
and **defaults to enabled** — so we must explicitly disable it on cheap phases.

```python
DS_FLASH = "deepseek-v4-flash"   # cheap: 1M ctx, 384K max out
DS_PRO   = "deepseek-v4-pro"     # strong default
# thinking: extra_body={"thinking": {"type": "enabled"|"disabled"}}, reasoning_effort "high"|"max"
```

Per-phase policy (mirrors today's cheap=haiku / mid=sonnet / heavy=opus intent):

| Phase / case | model | thinking | effort |
|---|---|---|---|
| report | flash | disabled | — |
| hunt — no-signal root | flash | disabled | — |
| triage | flash | disabled | — |
| hunt — suspected, conf < 0.6 | flash | disabled | — |
| hunt — seed / suspected conf ≥ 0.6 | pro | disabled | — |
| validate | pro | enabled | high |
| hunt — impact-class lead (staged) | pro | enabled | high |
| senior-consult (the opus backstop) | pro | enabled | max |

- `model_for()` keeps its current signature; values become the DeepSeek ids.
- Add `thinking_for(phase, *, case=None, seed=None) -> tuple[bool, str]` returning
  `(enabled, effort)`.
- `--model X` still force-overrides every phase (blunt escape hatch).
- `consult_budget()` / `ConsultLedger` logic is unchanged — only model strings swap.
- `DEFAULT_PROVIDER` becomes `"deepseek"`. Model id strings live in `config.py`
  constants, overridable by env, so a future V4 rename is a one-line change.

---

## 5. Data flow (one hunt dispatch)

```
run_agent(role, body, in_scope, provider=DeepSeekProvider, model, max_turns, timeout)
  └─ provider.complete(prompt, model, max_turns, timeout, tools_on)
       client = OpenAI(api_key=DEEPSEEK_API_KEY, base_url=https://api.deepseek.com)
       messages = [system/role+ROE, user(prompt)]
       loop  (≤ max_turns, wall-clock ≤ timeout):
         resp = client.chat.completions.create(
                   model=model, messages=messages, tools=function_schemas,
                   reasoning_effort=effort,
                   extra_body={"thinking": {"type": enabled|disabled}})
         msg = resp.choices[0].message
         messages.append(msg)                 # carries reasoning_content (required)
         if msg.tool_calls:
             for tc in msg.tool_calls:
                 if not scope_gate.allows(tc): result = "DENIED: out of scope"
                 else:                          result = exec(shell | mcp_bridge)(tc)
                 messages.append({"role":"tool","tool_call_id":tc.id,"content":result})
             continue
         text = msg.content
         if extract_json(text) is not None: return text   # final block → done
       return text   # max_turns/timeout hit → return best-effort content
  └─ dispatch.extract_json(text) → {"role":..., "raw":text, "data":...}
```

Everything outside the provider is unchanged: blackboard, phase machine, consult
ledger, post-PoC scope audit, the final-JSON contract.

---

## 6. Safety (must hold — three deterministic layers, never LLM judgment)

1. **Per-tool-call scope gate (new, stronger than today).** Because *we* now execute
   the tools (no claude `bypassPermissions` sandbox), the scope gate becomes the whole
   safety boundary. Every `shell` and MCP tool call is checked fail-closed **before**
   exec — including the host in any `Host:` header. A denied call returns a `DENIED`
   tool result to the model rather than executing.
2. **Rules of engagement** prompt prefix (`dispatch.build_roe`) — unchanged.
3. **Post-PoC scope audit** — unchanged; a finding whose PoC touched an out-of-scope
   host is not promoted.

Aggressive/exploit tools (sqlmap, metasploit) additionally require explicit `--confirm`,
as today. Findings without a demonstrable, in-scope PoC are never reported.

---

## 7. Cost model

Per 1M tokens (USD), from DeepSeek pricing (2026-06):

| Model | input (cache miss) | input (cache hit) | output |
|---|---|---|---|
| deepseek-v4-flash | $0.14 | $0.0028 | $0.28 |
| deepseek-v4-pro | $0.435 | $0.003625 | $0.87 |

Levers:
- Cheap phases run flash with thinking **disabled**.
- Prompt-cache reuse makes repeated context ~50× cheaper on input — keep the stable
  system/ROE/skill prefix first in the message list so it caches.
- Thinking (pro, high/max) is reserved for validate, senior-consult, and staged
  impact-class hunt leads only.

---

## 8. Error handling (mirrors `ClaudeCodeProvider._LIMIT_MARKERS`)

The provider must never let an API failure masquerade as agent output (would corrupt
reports / fabricate findings). Map to empty-result + `event_log.emit("limit_hit", …)`:

- **429** (concurrency exceeded; flash 2500 / pro 500 per account): bounded
  exponential backoff retry; if still failing, empty-result.
- **402 / insufficient balance**: empty-result + limit_hit.
- **401 / auth / invalid key**: empty-result + limit_hit.
- **timeout** (per-call `timeout`, or the server's 10-min no-inference close):
  empty-result.

Keep-alive blank lines on non-stream responses are handled by the OpenAI SDK; the
per-call `timeout` remains the wall-clock bound the loop enforces.

---

## 9. Testing & rollout

- **`FakeDeepSeekClient`** — a scripted stand-in for the OpenAI client: yields a
  programmed sequence of assistant messages (some with `tool_calls`, a final one with
  a ```json``` block) so `agent_loop` + scope gate are tested deterministically with no
  network. Lives in `agent/deepseek/tests/`.
- **`FakeProvider`** (existing) is unchanged; `--mock` still runs the whole pipeline
  offline.
- New tests:
  - loop terminates on final JSON; respects `max_turns` / `timeout`.
  - scope gate denies an out-of-scope `shell` curl and an out-of-scope `Host:` header
    **before** exec (fail-closed).
  - `mcp_bridge` skips a server with a missing env (`BURP_MCP_JAR`) and still runs.
  - error mapping: 429 retries then empties; 402 / auth → empty + limit_hit.
  - `reasoning_content` is carried back across a tool-call turn.
  - `thinking_for` returns the right `(enabled, effort)` per phase/case.
- **Secrets:** `DEEPSEEK_API_KEY` env var (documented in CLAUDE.md commands block).
- **Flag:** `--provider {deepseek,claude-code}`, default `deepseek`. `claude-code`
  remains fully functional for A/B and fallback.

---

## 10. Open questions / future work

- All four MCP servers (rag/hackerone/burp/caido) are stdio-bridged in v1 — full
  parity. Burp/Caido need their own env (`BURP_MCP_JAR`, npx); v1 degrades gracefully
  when absent. A clearer preflight notice for the unset-jar case (see memory
  `project_burp_mcp_jar_env`) is a separate follow-up.
- Streaming + a live token-cost meter in the dashboard — future.
- Optional `user_id` isolation if we run concurrent engagements under one account.
