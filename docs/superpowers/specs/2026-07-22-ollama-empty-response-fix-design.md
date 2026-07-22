# Fix: Ollama silent-empty-response on real hunt prompts — Design

**Date:** 2026-07-22
**Status:** approved-for-planning

## Problem

Both `HybridProvider` and `OllamaProvider` (`agent/ollama_provider.py`) talk to
Ollama through its OpenAI-compatible `/v1/chat/completions` shim via the
`openai` Python SDK. Empirically reproduced (outside the pipeline, against a
live `qwen3.5:9b` on Ollama):

- The real hunt prompt (persona + skill + ROE + lead body, ~14.5k chars) sent
  through this shim returns `content=''`, `tool_calls=None`,
  `finish_reason='length'` — the model exhausted its entire output-token
  budget on invisible chain-of-thought (`qwen3.5:9b` is a thinking-capable
  model) before ever emitting a visible answer or a tool call.
- The identical content sent to Ollama's **native** `/api/chat` endpoint with
  `think: false` and `options: {num_ctx: 16384, num_predict: 1024}` produces a
  real, coherent answer.
- Every attempt to pass those same fields (`think`, `options.num_ctx`,
  `options.num_predict`) through the `openai` SDK's `extra_body` on the `/v1`
  shim — nested under `options`, flattened, alone or combined — still produced
  `finish_reason='length'` with empty output. The OpenAI-compat shim does not
  forward these Ollama-specific fields.
- A generic-text padding block of equal length to the real persona/skill
  context does NOT trigger the failure — it is not a pure prompt-length/
  context-window effect, it is the interaction between the thinking model's
  default behavior and the actual persona-heavy prompt content.

**Impact:** every hunt call in both the earlier `HybridProvider` validation
run and a full `OllamaProvider` run returned empty (`num_turns=1`,
`thoughts=[]` in telemetry) — the hunt loop correctly-but-misleadingly logged
these as `"why_no_candidate": "", "surface_reached": false` (a legitimate
"dead lead" outcome), when in fact the model never got a chance to answer at
all. This is a **silent** failure mode, worse than a crash or timeout: nothing
in the current telemetry distinguishes "the model genuinely found nothing"
from "the model's answer was eaten by its own hidden reasoning."

## Fix

Rebuild `_OllamaCaller`'s per-turn model call to use Ollama's **native**
`/api/chat` endpoint directly over HTTP (stdlib `urllib`, no new dependency —
confirmed no `requests` dependency exists in this repo today), instead of the
`openai` SDK. Explicitly send:

```json
{"model": "...", "messages": [...], "tools": [...], "stream": false,
 "think": false, "options": {"num_ctx": 32768, "num_predict": 4096}}
```

`run_loop` (`agent/deepseek/agent_loop.py`, shared with `DeepSeekProvider`,
**not modified** by this fix) expects a message object exposing `.content`,
`.tool_calls` (each with `.id`, `.function.name`, `.function.arguments` as a
JSON **string**), and `.usage` (`.prompt_tokens`, `.completion_tokens`).
Ollama's native response shape differs (tool-call `arguments` come back as a
JSON **object**, not a string; no `id` field; usage fields are
`prompt_eval_count`/`eval_count`) — a small adapter translates the raw
response dict into that exact shape, so `run_loop` and both providers'
`complete()` methods need zero changes.

## Non-goals

- No change to `run_loop`, `HybridProvider.complete()`, or
  `OllamaProvider.complete()` — this fix is entirely inside how a single
  Ollama turn is fetched (`_client_or_build`/`_make_create_fn`), not the
  fallback/no-fallback semantics either provider already has.
- No change to `DeepSeekProvider` — it doesn't talk to Ollama and is
  unaffected.
- Not adding a new HTTP dependency — stdlib `urllib.request` only.
- Not solving "make qwen3.5:9b's hunt-quality good" — this fix only ensures
  the model actually gets to answer. Whether its answers are good enough to
  find real vulnerabilities is a separate, later question (the "propose
  improvements" telemetry analysis covers this).

## Architecture

### New config constants (`agent/config.py`, alongside existing `OLLAMA_*`)

```python
OLLAMA_NUM_CTX = int(os.environ.get("OLLAMA_NUM_CTX", "32768"))
OLLAMA_NUM_PREDICT = int(os.environ.get("OLLAMA_NUM_PREDICT", "4096"))
```

32768 tokens comfortably covers the ~14.5k-char (~4k token) persona-heavy hunt
prompt with headroom for longer dedicated-hunt personas; 4096 output tokens
leaves room for both any residual thinking and the actual JSON answer. Both
env-overridable, same pattern as `OLLAMA_MODEL`/`OLLAMA_BASE_URL`.

### `agent/ollama_provider.py` changes

`_OllamaCaller.__init__`'s `client` parameter is renamed to `post_fn` — it was
always an injection seam for tests (production call sites never pass it), and
"client" no longer describes what's injected (a `(url, body) -> dict`
callable, not an SDK client object):

```python
def __init__(self, deepseek, *, base_url: str, model: str, post_fn=None,
             event_log=None):
    ...
    self._post_fn = post_fn
```

Replace `_client_or_build`/`_make_create_fn` with:

```python
def _chat_url(self) -> str:
    base = self._base_url.rstrip("/")
    if base.endswith("/v1"):
        base = base[:-len("/v1")]
    return base + "/api/chat"

def _post_or_build(self):
    if self._post_fn is None:
        self._post_fn = _default_post
    return self._post_fn

def _make_create_fn(self, tools: list[dict]):
    post_fn = self._post_or_build()
    url = self._chat_url()

    def create_fn(messages):
        body = {"model": self._ollama_model, "messages": messages,
                "stream": False, "think": False,
                "options": {"num_ctx": OLLAMA_NUM_CTX,
                            "num_predict": OLLAMA_NUM_PREDICT}}
        if tools:
            body["tools"] = tools
        return _adapt_message(post_fn(url, body))
    return create_fn
```

Module-level helpers (new):

```python
def _default_post(url: str, body: dict) -> dict:
    import json as _json
    import urllib.request
    data = _json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=OLLAMA_API_TIMEOUT) as resp:
        return _json.loads(resp.read())


def _adapt_message(resp: dict):
    from types import SimpleNamespace
    import json as _json
    msg = resp.get("message") or {}
    raw_calls = msg.get("tool_calls") or []
    tool_calls = [
        SimpleNamespace(
            id=f"call_{i}",
            function=SimpleNamespace(
                name=tc.get("function", {}).get("name", ""),
                arguments=_json.dumps(tc.get("function", {}).get("arguments") or {})))
        for i, tc in enumerate(raw_calls)
    ] or None
    return SimpleNamespace(
        content=msg.get("content", "") or "",
        tool_calls=tool_calls,
        reasoning_content=msg.get("thinking", "") or "",
        usage=SimpleNamespace(
            prompt_tokens=resp.get("prompt_eval_count", 0) or 0,
            completion_tokens=resp.get("eval_count", 0) or 0))
```

Everything else in `_OllamaCaller` (`_emit_llm_call`, `_complete_ollama`,
`close()`, `event_log`/`last_cost_usd`/`last_thoughts` properties) and both
`HybridProvider`/`OllamaProvider` are **unchanged** — they only ever call
`self._make_create_fn(tools)` and consume the returned `create_fn`; the
adapter makes the native-response object shape-compatible with what they
already expect from the old OpenAI-SDK path.

### Timeout

`OLLAMA_API_TIMEOUT` (currently 45s, unchanged constant name) now bounds the
raw HTTP socket read for a single `/api/chat` call. With `num_predict=4096`
and `think:false`, a real local generation should stay well under this on
CPU/GPU-adequate hardware, but 45s was sized for a *much smaller* implicit
Ollama default — if a real run shows this timing out under the new larger
`num_predict`, that is an expected, visible, single-call failure (mapped to
an exception `OllamaProvider` propagates, or a fallback `HybridProvider`
takes) — a categorically different, non-silent failure mode than today's bug.
Not raising the timeout preemptively in this fix; watch it in the follow-up
validation run.

## Testing

`agent/tests/test_ollama_provider.py`'s fake-client harness
(`_FakeOllamaClient`/`_Msg`/`_Choice`/`_Resp`/`_TC`/`_Fn`, mimicking the
`openai` SDK's `.chat.completions.create`) is replaced with a fake `post_fn`
returning raw Ollama-native response dicts directly — simpler than before,
since the adapter now lives in production code rather than being reconstructed
by the fake. Every existing test (all 16, both `HybridProvider` and
`OllamaProvider` coverage) is re-pointed at this new fake with equivalent
assertions — this is a mechanical harness swap, not a coverage reduction.

New tests specific to this fix:
1. The request body sent to `post_fn` includes `"think": false` and
   `"options": {"num_ctx": 32768, "num_predict": 4096}` (asserted against the
   actual `OLLAMA_NUM_CTX`/`OLLAMA_NUM_PREDICT` config values, not hardcoded
   numbers, so a future env override is honored by the test too).
2. The URL passed to `post_fn` strips a trailing `/v1` from `base_url` and
   appends `/api/chat` (e.g. `http://x:11434/v1` → `http://x:11434/api/chat`).
3. A native-shaped tool-call response (`arguments` as a dict, no `id` field)
   round-trips correctly: `run_loop`'s `json.loads(tc.function.arguments)`
   succeeds and the executor receives the right call.
4. `_adapt_message` on a response with `tool_calls: []` (empty list, not
   absent) yields `tool_calls=None` on the adapted message (matches
   `run_loop`'s `if tool_calls:` falsy-empty-list check).

## Open risk (tracked, not blocking)

This fix ensures qwen3.5:9b actually gets to respond — it does not guarantee
its responses are useful hunt decisions. The manual smoke test after this
fix lands should re-run the Juice Shop validation and check whether
`turns` counts now show real multi-turn tool-calling (not just `turns=1`
every time) and whether `payloads_tried`/`surface_reached` in `hunt_verdict`
events start showing real activity — that's the next open question, separate
from this fix.
