# Triage Cost Fix + AI Reasoning Visibility Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cut triage's per-host cost so wide-scope programs (e.g. tiktok.com's 692 core hosts) clear triage and reach hunt in reasonable time, and persist each LLM turn's reasoning (DeepSeek's `reasoning_content` + tool-call rationale) onto the existing `llm_call` event so the dashboard's Flow/Map cards can show it.

**Architecture:** Two independent, sequential changes to the same call path. (A) Tighten `agent/triage.py`'s turn/request budget — config constant + explicit prompt cap, no structural change. (B) Thread a `thoughts_sink` list through `agent/deepseek/agent_loop.py::run_loop` → `agent/deepseek/provider.py::complete()` → the existing `llm_call` event's `detail`, then add one branch to `dashboard/frontend/src/explain.js` that reads it. No new event types, no new UI components — everything rides the existing `llm_call` card/node.

**Tech Stack:** Python (pytest), JS (vitest), DeepSeek OpenAI-compatible API (`reasoning_content` field on chat completion messages), React Flow dashboard (existing `explain()`/`DetailPanel` pipeline).

## Global Constraints

- No new event type — `thoughts` is a field inside the existing `llm_call` event's `detail`.
- Per-turn caps: `text` ≤ 400 chars, `reasoning` ≤ 1500 chars, each tool call's `args` ≤ 200 chars (from the spec, section B).
- Sink keeps only the most recent 15 turns (from the spec, section B).
- `ClaudeCodeProvider` is out of scope — no `thoughts` field there, and the frontend must not crash on its absence (from the spec, "Out of scope").
- Frontend: no new components — only `dashboard/frontend/src/explain.js` changes (from the spec, section D and the user's explicit direction: "just insert reasoning in the card in correct layout").
- Existing `reasoning`/`decision` event emission elsewhere in `orchestrator.py` is untouched — additive, not replaced.

---

### Task 1: Cut triage's turn budget and add an explicit request cap

**Files:**
- Modify: `agent/config.py:44`
- Modify: `agent/triage.py:29-46` (the `_body` function)
- Test: `agent/tests/test_triage.py`

**Interfaces:**
- Consumes: nothing new.
- Produces: `TRIAGE_MAX_TURNS = 3` (was `8`) in `agent/config.py`, still imported by `agent/triage.py` unchanged. `_body()`'s returned prompt string now contains the line `"Make AT MOST 2 HTTP requests total (e.g. / and one high-signal path). Do NOT enumerate config/internal/admin paths — that is the hunter's job, not triage's."` — later tasks don't depend on this text verbatim, but keep the constant name `TRIAGE_MAX_TURNS`.

- [ ] **Step 1: Write the failing test for the prompt cap line**

Add to `agent/tests/test_triage.py` (append after the existing CVE-lead tests):

```python
def test_run_triage_caps_request_count_in_prompt():
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['[]'])
    run_triage("api.t.com", fp, in_scope=["*.t.com"], provider=provider)
    assert "AT MOST 2 HTTP requests" in provider.calls[0]
```

Also add to `agent/tests/test_config.py`, right after the existing `test_new_knobs_present` test (`agent/tests/test_config.py:49-51`):

```python
def test_triage_max_turns_is_three():
    # Cut from 8 -> 3: triage was spending its full budget on hunt-style path
    # enumeration instead of a light first pass (2026-07-02 spec).
    assert config.TRIAGE_MAX_TURNS == 3
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_triage.py::test_run_triage_caps_request_count_in_prompt agent/tests/test_config.py::test_triage_max_turns_is_three -v`
Expected: FAIL — the triage test fails with `AssertionError: assert 'AT MOST 2 HTTP requests' in ...` (the line doesn't exist yet); the config test fails with `AssertionError: assert 8 == 3`.

- [ ] **Step 3: Add the cap line to `_body()`**

In `agent/triage.py`, the `_body` function currently ends with:

```python
    lines.append(
        "Probe lightly (read-only, via Burp), then return the suspected classes "
        "as the JSON array described in your persona."
    )
    return "\n".join(lines)
```

Change it to:

```python
    lines.append(
        "Make AT MOST 2 HTTP requests total (e.g. / and one high-signal path). "
        "Do NOT enumerate config/internal/admin paths — that is the hunter's "
        "job, not triage's."
    )
    lines.append(
        "Probe lightly (read-only, via Burp), then return the suspected classes "
        "as the JSON array described in your persona."
    )
    return "\n".join(lines)
```

- [ ] **Step 4: Run the triage test to verify it passes**

Run: `python3 -m pytest agent/tests/test_triage.py::test_run_triage_caps_request_count_in_prompt -v`
Expected: PASS

- [ ] **Step 5: Lower `TRIAGE_MAX_TURNS` in config**

In `agent/config.py:44`, change:

```python
TRIAGE_MAX_TURNS = 8            # fast triage agent — low turn budget
```

to:

```python
TRIAGE_MAX_TURNS = 3            # fast triage agent — low turn budget (cut from
                                  # 8: triage was spending its full budget doing
                                  # hunt-style path enumeration instead of a
                                  # light first pass — see 2026-07-02 spec)
```

- [ ] **Step 6: Run the full triage + config test suites**

Run: `python3 -m pytest agent/tests/test_triage.py agent/tests/test_config.py -v`
Expected: PASS (all existing tests still pass — `test_config.py`'s check is `> 0`, not an exact value, so it's unaffected).

- [ ] **Step 7: Commit**

```bash
git add agent/config.py agent/triage.py agent/tests/test_triage.py
git commit -m "fix(agent): cut triage turn budget 8->3, cap triage to 2 HTTP requests

Triage was spending its full 8-turn budget on hunt-style path
enumeration (/config/settings/production.yml, /internal/, etc.)
instead of a light first pass, stalling wide-scope runs (e.g.
tiktok.com's 692 core hosts) in triage for hours before hunt starts."
```

---

### Task 2: Capture per-turn reasoning in `run_loop`

**Files:**
- Modify: `agent/deepseek/agent_loop.py`
- Test: `agent/deepseek/tests/test_agent_loop.py`

**Interfaces:**
- Consumes: nothing new from Task 1.
- Produces: `run_loop(create_fn, executor, messages, *, max_turns, timeout, extract_json=_extract_json, usage_sink=None, thoughts_sink=None) -> str`. When `thoughts_sink` is a list, `run_loop` appends one dict per turn that produced tool calls:
  `{"text": str, "reasoning": str, "tool_calls": [{"name": str, "args": str}, ...]}`
  with `text` capped to 400 chars, `reasoning` capped to 1500 chars, and each tool call's `args` capped to 200 chars. `thoughts_sink` is otherwise untouched (no cap applied inside `run_loop` on the *number* of entries — that capping happens in Task 3, at the provider, matching how `usage_sink` already works uncapped here too).

- [ ] **Step 1: Write the failing test**

Add to `agent/deepseek/tests/test_agent_loop.py` (append at the end):

```python
def test_run_loop_collects_thoughts_per_turn():
    """thoughts_sink accumulates one entry per tool-calling turn, with capped fields."""
    scripted = [
        _Msg(content="I should check the login form",
             reasoning_content="the fingerprint shows a login form, testing it first",
             tool_calls=[_TC("c1", "shell", '{"command": "curl https://api.t.com/login"}')]),
        _Msg(content='```json\n{"ok": true}\n```'),
    ]
    calls = iter(scripted)
    sink = []
    out = run_loop(lambda m: next(calls), _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=5, timeout=30, thoughts_sink=sink)
    assert '"ok": true' in out
    assert len(sink) == 1
    assert sink[0]["text"] == "I should check the login form"
    assert sink[0]["reasoning"] == "the fingerprint shows a login form, testing it first"
    assert sink[0]["tool_calls"] == [
        {"name": "shell", "args": '{"command": "curl https://api.t.com/login"}'}]


def test_run_loop_caps_thought_field_lengths():
    """Each field is truncated to its cap even when the model returns more."""
    long_text = "x" * 1000
    long_reasoning = "y" * 3000
    long_args = json.dumps({"command": "z" * 500})
    scripted = [
        _Msg(content=long_text, reasoning_content=long_reasoning,
             tool_calls=[_TC("c1", "shell", long_args)]),
        _Msg(content='```json\n{}\n```'),
    ]
    calls = iter(scripted)
    sink = []
    run_loop(lambda m: next(calls), _executor(),
             messages=[{"role": "user", "content": "go"}],
             max_turns=5, timeout=30, thoughts_sink=sink)
    assert len(sink[0]["text"]) == 400
    assert len(sink[0]["reasoning"]) == 1500
    assert len(sink[0]["tool_calls"][0]["args"]) == 200


def test_run_loop_thoughts_sink_none_by_default():
    """When thoughts_sink is omitted, run_loop behaves exactly as before."""
    scripted = [_Msg(content='```json\n{"ok": true}\n```')]
    calls = iter(scripted)
    out = run_loop(lambda m: next(calls), _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=5, timeout=30)
    assert '"ok": true' in out
```

Add `import json` to the top of `agent/deepseek/tests/test_agent_loop.py` if not already present (check the existing imports — currently the file only imports `SimpleNamespace`, `run_loop`, `ToolExecutor`, `ScopeGate`; `json` is not yet imported).

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/deepseek/tests/test_agent_loop.py -v -k thoughts`
Expected: FAIL — `TypeError: run_loop() got an unexpected keyword argument 'thoughts_sink'`

- [ ] **Step 3: Implement `thoughts_sink` in `run_loop`**

In `agent/deepseek/agent_loop.py`, replace the whole function with:

```python
def run_loop(create_fn: Callable[[list], object], executor, messages: list, *,
             max_turns: int, timeout: int, extract_json=_extract_json,
             usage_sink=None, thoughts_sink=None) -> str:
    start = time.monotonic()
    last_text = ""
    for _ in range(max_turns):
        if time.monotonic() - start > timeout:
            break
        msg = create_fn(messages)               # may raise (provider maps it)
        messages.append(msg)                    # whole object -> carries reasoning_content
        if usage_sink is not None:
            u = getattr(msg, "usage", None)
            if u is not None:
                usage_sink.append(u)
        tool_calls = getattr(msg, "tool_calls", None)
        if tool_calls:
            if thoughts_sink is not None:
                thoughts_sink.append({
                    "text": (msg.content or "")[:400],
                    "reasoning": (getattr(msg, "reasoning_content", "") or "")[:1500],
                    "tool_calls": [
                        {"name": tc.function.name, "args": (tc.function.arguments or "")[:200]}
                        for tc in tool_calls
                    ],
                })
            for tc in tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                result = executor.execute(tc.function.name, args)
                messages.append({"role": "tool", "tool_call_id": tc.id,
                                 "content": result})
            continue
        # Any no-tool-call turn ends the loop — whether it carries a final
        # ```json``` block or is plain prose. dispatch.extract_json (called by
        # the caller) decides if there is parseable data.
        return msg.content or ""
    return last_text
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/deepseek/tests/test_agent_loop.py -v`
Expected: PASS (all tests, including the 3 new ones and the pre-existing ones).

- [ ] **Step 5: Commit**

```bash
git add agent/deepseek/agent_loop.py agent/deepseek/tests/test_agent_loop.py
git commit -m "feat(agent): capture per-turn reasoning in run_loop via thoughts_sink

Each tool-calling turn's assistant text, reasoning_content, and tool
calls are appended to an optional thoughts_sink list (fields capped:
text 400c, reasoning 1500c, tool args 200c). Opt-in — omitted sink
means unchanged behavior."
```

---

### Task 3: Thread `thoughts_sink` through `DeepSeekProvider` into the `llm_call` event

**Files:**
- Modify: `agent/deepseek/provider.py`
- Test: `agent/deepseek/tests/test_provider.py`

**Interfaces:**
- Consumes: `run_loop(..., thoughts_sink=None)` from Task 2 — same signature, same per-turn dict shape `{"text": str, "reasoning": str, "tool_calls": [{"name": str, "args": str}, ...]}`.
- Produces: the `llm_call` event's `detail` dict gains a `"thoughts"` key: the last 15 entries of the sink (`thoughts_sink[-15:]`), or `[]` if no tool-calling turns occurred. Existing `detail` keys (`model`, `input_tokens`, `output_tokens`, `cost_usd`, `num_turns`) are unchanged.

- [ ] **Step 1: Write the failing test**

Add to `agent/deepseek/tests/test_provider.py` (append after `test_complete_emits_llm_call_summed`):

```python
def test_complete_emits_thoughts_on_llm_call(monkeypatch):
    """complete() attaches the accumulated thoughts_sink to the llm_call event."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log)

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, thoughts_sink=None, **kw):
        if thoughts_sink is not None:
            thoughts_sink.append({"text": "checking login", "reasoning": "why",
                                  "tool_calls": [{"name": "shell", "args": "curl ..."}]})
        return "result"

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    prov.complete("hi", model="deepseek-chat")
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert calls[0]["detail"]["thoughts"] == [
        {"text": "checking login", "reasoning": "why",
         "tool_calls": [{"name": "shell", "args": "curl ..."}]}]


def test_complete_caps_thoughts_to_last_15_turns(monkeypatch):
    """Only the most recent 15 turns survive onto the llm_call event."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log)

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, thoughts_sink=None, **kw):
        if thoughts_sink is not None:
            for i in range(20):
                thoughts_sink.append({"text": f"turn {i}", "reasoning": "", "tool_calls": []})
        return "result"

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    prov.complete("hi", model="deepseek-chat")
    calls = [e for e in log.events if e["type"] == "llm_call"]
    thoughts = calls[0]["detail"]["thoughts"]
    assert len(thoughts) == 15
    assert thoughts[0]["text"] == "turn 5"    # oldest 5 dropped
    assert thoughts[-1]["text"] == "turn 19"  # most recent kept


def test_complete_thoughts_empty_when_no_tool_calls(monkeypatch):
    """A plain no-tool-call reply yields thoughts=[] (no synthetic entry)."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log)

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, thoughts_sink=None, **kw):
        return "result"   # thoughts_sink stays empty — no tool-calling turn happened

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    prov.complete("hi", model="deepseek-chat")
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert calls[0]["detail"]["thoughts"] == []
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/deepseek/tests/test_provider.py -v -k thoughts`
Expected: FAIL — `KeyError: 'thoughts'` (the `llm_call` event doesn't carry the field yet).

- [ ] **Step 3: Wire `thoughts_sink` through `complete()` and `_emit_llm_call`**

In `agent/deepseek/provider.py`, change `_emit_llm_call` from:

```python
    def _emit_llm_call(self, model: str, usage_sink: list) -> None:
        if self._event_log is None:
            return
        from amaterasu.agent.config import llm_cost_usd
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        self._event_log.emit(
            "llm_call",
            host=getattr(self._event_log, "_current_host", None),
            phase=getattr(self._event_log, "_current_phase", None),
            detail={
                "model": model,
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "cost_usd": llm_cost_usd(model, in_tok, out_tok),
                "num_turns": len(usage_sink),
            },
        )
```

to:

```python
    def _emit_llm_call(self, model: str, usage_sink: list, thoughts_sink: list) -> None:
        if self._event_log is None:
            return
        from amaterasu.agent.config import llm_cost_usd
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        self._event_log.emit(
            "llm_call",
            host=getattr(self._event_log, "_current_host", None),
            phase=getattr(self._event_log, "_current_phase", None),
            detail={
                "model": model,
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "cost_usd": llm_cost_usd(model, in_tok, out_tok),
                "num_turns": len(usage_sink),
                "thoughts": thoughts_sink[-15:],
            },
        )
```

Then change `complete()` from:

```python
    def complete(self, prompt: str, *, model: str, max_turns: int = 40,
                 timeout: int = 600, tools_on: bool = False, thinking=None) -> str:
        tools = self._executor.schemas()
        create_fn = self._make_create_fn(model, tools, thinking)
        messages = [{"role": "user", "content": prompt}]
        usage_sink: list = []
        try:
            text = run_loop(create_fn, self._executor, messages,
                            max_turns=max_turns, timeout=timeout,
                            usage_sink=usage_sink)
        except LimitHit as exc:
            self._emit_limit(str(exc))
            return ""
        self._emit_llm_call(model, usage_sink)
        return text
```

to:

```python
    def complete(self, prompt: str, *, model: str, max_turns: int = 40,
                 timeout: int = 600, tools_on: bool = False, thinking=None) -> str:
        tools = self._executor.schemas()
        create_fn = self._make_create_fn(model, tools, thinking)
        messages = [{"role": "user", "content": prompt}]
        usage_sink: list = []
        thoughts_sink: list = []
        try:
            text = run_loop(create_fn, self._executor, messages,
                            max_turns=max_turns, timeout=timeout,
                            usage_sink=usage_sink, thoughts_sink=thoughts_sink)
        except LimitHit as exc:
            self._emit_limit(str(exc))
            return ""
        self._emit_llm_call(model, usage_sink, thoughts_sink)
        return text
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/deepseek/tests/test_provider.py -v`
Expected: PASS (all tests, including the 3 new ones — note `test_complete_emits_llm_call_summed`'s existing assertions on `detail["input_tokens"]` etc. still pass since those keys are unchanged, and it doesn't assert on `detail.keys()` exhaustively, only specific keys).

- [ ] **Step 5: Run the full agent test suite to catch any other caller of `_emit_llm_call`**

Run: `grep -rn "_emit_llm_call" agent/`
Expected: only the definition (in `provider.py`) and the call site inside `complete()` — no other caller to update.

Run: `python3 -m pytest agent/tests agent/deepseek/tests -v`
Expected: PASS (full agent suite, no regressions).

- [ ] **Step 6: Commit**

```bash
git add agent/deepseek/provider.py agent/deepseek/tests/test_provider.py
git commit -m "feat(agent): attach per-turn thoughts to the llm_call event

_emit_llm_call now takes thoughts_sink and stores its last 15 entries
under detail.thoughts on the existing llm_call event — no new event
type. Empty list when no tool-calling turn happened."
```

---

### Task 4: Surface `llm_call.detail.thoughts` in the dashboard's `explain()`

**Files:**
- Modify: `dashboard/frontend/src/explain.js`
- Test: `dashboard/frontend/src/explain.test.js`

**Interfaces:**
- Consumes: an event/node whose `type === 'llm_call'` and whose `detail` may contain `thoughts: [{text, reasoning, tool_calls: [{name, args}]}]` (from Task 3) — or may be absent/undefined (older events, or `ClaudeCodeProvider` events per the spec's "Out of scope"). Also consumes a `phase` rollup card's `subEvents` array (already existing shape from `dashboard/frontend/src/flow/storyline.js`), which may include `llm_call` sub-events with the same `detail.thoughts` shape.
- Produces: `explain(node, opts)` returns `{ headline, lines, quotes, outcome }` as before — for an `llm_call` node/card, `quotes` gains one entry per turn (the turn's `reasoning`, falling back to `text` if `reasoning` is empty, skipped entirely if both are empty) and `lines` gains one entry per tool call formatted as `"<name>(<args>)"`.

- [ ] **Step 1: Write the failing tests**

Add to `dashboard/frontend/src/explain.test.js` (append after the `finding` describe block):

```js
describe('explain — llm_call raw node with thoughts', () => {
  const node = {
    type: 'llm_call', host: 'api.x', phase: 'hunt',
    detail: {
      model: 'deepseek-v4-pro', input_tokens: 100, output_tokens: 40,
      thoughts: [
        { text: 'checking login form', reasoning: 'fingerprint shows a login form, testing it',
          tool_calls: [{ name: 'shell', args: 'curl https://api.x/login' }] },
        { text: 'trying sqli payload', reasoning: '',
          tool_calls: [{ name: 'mcp__burp__send_http1_request', args: "content: 'GET /login?u=1\\' OR 1=1--'" }] },
      ],
    },
  }
  it('quotes each turn\'s reasoning (falling back to text when reasoning is empty)', () => {
    const r = explain(node)
    expect(r.quotes).toContain('fingerprint shows a login form, testing it')
    expect(r.quotes).toContain('trying sqli payload')   // fallback to text, reasoning was ''
  })
  it('lists each tool call as name(args)', () => {
    const r = explain(node)
    expect(r.lines.join(' ')).toMatch(/shell\(curl https:\/\/api\.x\/login\)/)
    expect(r.lines.join(' ')).toMatch(/mcp__burp__send_http1_request\(/)
  })
})

describe('explain — llm_call with no thoughts field', () => {
  it('does not crash on an older event with no thoughts key', () => {
    const node = { type: 'llm_call', host: 'api.x', detail: { model: 'deepseek-v4-flash' } }
    const r = explain(node)
    expect(r.quotes).toEqual([])
  })
})

describe('explain — phase rollup card with an llm_call sub-event', () => {
  const card = {
    type: 'phase', host: 'api.x', phase: 'hunt', label: 'Hunt · 1 ação',
    detail: {},
    subEvents: [
      { type: 'llm_call', detail: { model: 'deepseek-v4-pro',
        thoughts: [{ text: 'probing the redirect param', reasoning: '',
          tool_calls: [{ name: 'shell', args: 'curl -I https://api.x/go?url=1' }] }] } },
    ],
  }
  it('surfaces the sub-event\'s thoughts as quotes on the rollup card', () => {
    const r = explain(card)
    expect(r.quotes).toContain('probing the redirect param')
  })
})
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd dashboard/frontend && npx vitest run src/explain.test.js`
Expected: FAIL — the three new `describe` blocks fail (`llm_call` currently falls through to the `default` case in `explain()`'s switch, which pushes nothing tool-call-specific into `quotes`/`lines`).

- [ ] **Step 3: Add the `llm_call` case to `explain()`**

In `dashboard/frontend/src/explain.js`, the milestone-rollup block already scans `subs` for a `reasoning`-type sub-event:

```js
  // Milestone rollup (Flow phase card): summarize the collapsed sub-events.
  if (subs.length) {
    const tools = subs.filter((e) => ROLLUP.has(e.type))
      .map((e) => (e.detail && (e.detail.tool || e.detail.name || e.detail.model)) || e.type)
    if (tools.length) lines.push(`${tools.length} ações: ${[...new Set(tools)].join(', ')}`)
    const exits = subs.filter((e) => e.detail && e.detail.exit !== undefined && e.detail.exit !== 0)
    if (exits.length) lines.push(`${exits.length} com exit ≠ 0`)
    const reason = [...subs].reverse().find((e) => e.type === 'reasoning' && e.detail && e.detail.summary)
    if (reason) quotes.push(reason.detail.summary)
    const advice = [...subs].reverse().find((e) => e.type === 'consult' && e.detail && (e.detail.advice || e.detail.reason))
    if (advice) quotes.push(advice.detail.advice || advice.detail.reason)
  }
```

Add a helper function above `explain()` and a call to it in both the rollup block and the direct-node switch. First, add this helper near the top of the file (after the `ROLLUP` constant):

```js
// Turn an llm_call's detail.thoughts (per-turn reasoning/text + tool calls)
// into quotes/lines. Missing/empty thoughts is a no-op — never crashes on
// an older event or a provider that doesn't capture reasoning_content.
function pushThoughts(detail, lines, quotes) {
  for (const t of (detail && detail.thoughts) || []) {
    const said = t.reasoning || t.text
    if (said) quotes.push(said)
    for (const tc of t.tool_calls || []) lines.push(`${tc.name}(${tc.args})`)
  }
}
```

Then, in the milestone-rollup block, add an `llm_call` scan right after the `advice` line:

```js
    const advice = [...subs].reverse().find((e) => e.type === 'consult' && e.detail && (e.detail.advice || e.detail.reason))
    if (advice) quotes.push(advice.detail.advice || advice.detail.reason)
    for (const e of subs) if (e.type === 'llm_call') pushThoughts(e.detail, lines, quotes)
  }
```

Finally, in the `switch (node?.type)` block (the one with `case 'finding':`, `case 'consult':`, etc.), add a new case:

```js
    case 'tool_run':
      if (d.tool) lines.push(`${d.tool} → exit ${d.exit}`)
      break
    case 'llm_call':
      pushThoughts(d, lines, quotes)
      break
    default:
      break
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd dashboard/frontend && npx vitest run src/explain.test.js`
Expected: PASS (all tests, including the 4 new ones and the pre-existing ones).

- [ ] **Step 5: Run the full frontend test suite to catch regressions**

Run: `cd dashboard/frontend && npx vitest run`
Expected: PASS (no regressions in `storyline.test.js`, `laneLayout.test.js`, `Timeline.test.jsx`, etc.).

- [ ] **Step 6: Commit**

```bash
git add dashboard/frontend/src/explain.js dashboard/frontend/src/explain.test.js
git commit -m "feat(dashboard): surface llm_call reasoning/tool calls in explain()

Both the Flow phase-card rollup and the raw Map llm_call node now
show each turn's reasoning (falling back to plain text) as quotes,
and each tool call as a name(args) line — reusing the existing
llm_call card/node, no new component."
```

---

## Manual verification (after all 4 tasks)

- [ ] **Step 1: Run the full backend test suite**

Run: `python3 -m pytest agent/tests agent/deepseek/tests -v`
Expected: PASS, no regressions.

- [ ] **Step 2: Run the full frontend test suite**

Run: `cd dashboard/frontend && npx vitest run`
Expected: PASS, no regressions.

- [ ] **Step 3: Smoke-test triage cost reduction with `--mock`**

Run: `cd .. && python3 -m amaterasu.agent.orchestrator smoketest --scope demo.example.com --phases recon,fingerprint,triage --mock`
Expected: exits 0; this doesn't hit the real DeepSeek API but confirms the phase machine still runs end-to-end with the new `TRIAGE_MAX_TURNS` value and the new prompt text wired in without a crash.

- [ ] **Step 4: Confirm the dashboard renders without crashing on a real (pre-existing) events.jsonl that has no `thoughts` field**

Run: `cd dashboard/backend && python3 -m uvicorn main:app --reload &` then `cd ../frontend && npm run dev`, open a target with an existing `events.jsonl` (e.g. `airbnb.com`, which predates this change and has no `thoughts` field on its `llm_call` events) in both the Flow and Map tabs, click an `llm_call` card/node, confirm the DetailPanel opens without a JS error and simply shows no reasoning quotes (since `detail.thoughts` is `undefined` on old events).
Expected: no console error, `DetailPanel` renders `headline`/`raw` as before.
