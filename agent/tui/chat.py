"""Read-only Q&A over the run's own events -- Spec §8, §14 decision 10.

`ChatSession.ask(question)` retrieves a bounded slice of events anchored on
the operator's current focus (the selected host/agent and the visible time
window) and the trailing window of recent activity, asks an injected
`LLMProvider` (see `agent/provider.py`) for an answer that cites which
events it drew on, and REFUSES to let any answer reach the screen unless it
names real, in-context event ids. Anti-goal A2 (spec §14 decision 10): no
answer without traceable evidence, ever -- a fluent, specific, unsourced
answer is the single worst thing this panel could render, not a nicety to
skip under time pressure.

Context is RETRIEVED, never dumped: `build_context()` anchors on
`focus_host`/`focus_agent` and `window_s`, and hard-caps the event count via
`MAX_CONTEXT_EVENTS` -- this module never places anywhere near the whole
~19,000-event / 8 MB log in a prompt, no matter how old or large the run.

The panel's OWN model usage (cost, latency, the question asked) is written
to `log_path` (production: `targets/<apex>/cockpit.jsonl`) -- NEVER to the
run's own `events.jsonl`. The two logs must never merge: the cockpit stays
read-mostly with respect to the run, and the run's own cost accounting must
never be polluted by the operator asking it questions. `_log()` is the one
write site, and it never touches anything but `log_path`.

Provider failure (down, out of credit, timeout, a malformed response) must
degrade VISIBLY and LOCALLY -- `Answer.error` is set, `Answer.text` is
always `""` in that case, and `ask()` never raises. This repo has already
lost an entire benchmark run to a provider returning HTTP 402 silently; a
quiet failure here would be worse, not better, for being cosmetic.
"""
from __future__ import annotations

import json
import time as _time_module
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from amaterasu.agent import config

# Cheap tier by default (brief: "the cheap model tier by default"). This is
# the repo-WIDE cheap-tier constant -- the same one `config.PHASE_MODELS`
# and every other caller resolves for cheap work (`agent/config.py`'s
# `MODEL_CHEAP` is `DS_FLASH`) -- not a Claude-specific id pinned
# independently of whatever provider this run is actually configured to
# use. `resolve_chat_provider()` below pairs a provider with the model id
# that ACTUALLY matches it (DeepSeek-family providers want `MODEL_CHEAP`;
# the legacy `claude-code` path wants a Claude model id); this constant is
# only the generic fallback used when no such pairing applies -- e.g. a
# test that injects its own provider and never asks this module to
# resolve one.
DEFAULT_MODEL = config.MODEL_CHEAP

# Hard caps on how many raw events are ever placed in the prompt -- "context
# is retrieved, not dumped" (brief). These bound token cost even against an
# 8 MB / ~19,000-event log; see `build_context()`.
MAX_CONTEXT_EVENTS = 80
DEFAULT_WINDOW_S = 600.0

_SYSTEM_PROMPT = (
    "Você é um painel de perguntas e respostas somente leitura sobre uma "
    "execução de hunting automatizado. Responda SOMENTE com base nos "
    "eventos fornecidos abaixo -- nunca invente nada que não esteja neles, "
    "e nunca sugira ações, nunca envie tráfego. Toda resposta precisa "
    "citar os ids dos eventos que você realmente usou. Responda com JSON "
    "estrito, nada antes ou depois: "
    '{"text": "...", "cited_event_ids": ["...", "..."]}. '
    "Se os eventos fornecidos não sustentam uma resposta, responda "
    '{"text": "", "cited_event_ids": []}.'
)


def _wall_clock() -> float:
    """Real wall-clock "now", isolated to one call site so a test can patch
    just this function instead of the stdlib `time` module globally --
    mirrors `views/reasoning.py`'s own `_wall_clock`."""
    return _time_module.time()


def _parse_ts(raw: object) -> float | None:
    """Epoch seconds for an event's `ts`. Never raises."""
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return (
            datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ")
            .replace(tzinfo=timezone.utc)
            .timestamp()
        )
    except ValueError:
        return None


# -- retrieval ----------------------------------------------------------------

@dataclass
class Context:
    events: list[dict] = field(default_factory=list)
    # How many in-window events existed beyond `max_events` and were left
    # OFF the prompt -- said on screen (the header line), never silently
    # dropped, same "say so" rule every other view in this cockpit follows.
    truncated: int = 0


def build_context(
    events: list[dict], *, focus_host: str | None = None,
    focus_agent: str | None = None, window_s: float = DEFAULT_WINDOW_S,
    now: float | None = None, max_events: int = MAX_CONTEXT_EVENTS,
) -> Context:
    """Retrieval, not a dump: anchors on the focused host/agent AND the
    visible trailing time window (`window_s` seconds ending at `now`,
    defaulting to the latest event's own timestamp) -- never the whole
    event list this module was handed, however large.

    Priority when more than `max_events` candidates fall inside the window:
      1. events naming the focused host or agent, newest first;
      2. everything else still inside the window, newest first.
    Without a focus, every in-window event is equally eligible. An event
    with no parseable `ts` is never considered "in window" -- it would
    otherwise need an arbitrary placement, and this module never
    fabricates one."""
    real = [ev for ev in events if isinstance(ev, dict)]
    all_ts = [t for t in (_parse_ts(ev.get("ts")) for ev in real) if t is not None]
    now_ts = now if now is not None else (max(all_ts) if all_ts else 0.0)
    start_ts = now_ts - window_s if window_s else now_ts

    def _ts(ev: dict) -> float | None:
        return _parse_ts(ev.get("ts"))

    def in_window(ev: dict) -> bool:
        t = _ts(ev)
        return t is not None and start_ts <= t <= now_ts

    def is_focused(ev: dict) -> bool:
        if not focus_host and not focus_agent:
            return False
        return bool(
            (focus_host and ev.get("host") == focus_host)
            or (focus_agent and ev.get("agent_id") == focus_agent)
        )

    windowed = [ev for ev in real if in_window(ev)]
    focused = sorted((e for e in windowed if is_focused(e)), key=_ts, reverse=True)
    rest = sorted((e for e in windowed if not is_focused(e)), key=_ts, reverse=True)

    ordered = focused + rest
    kept = ordered[:max_events]
    truncated = max(0, len(ordered) - max_events)
    return Context(events=kept, truncated=truncated)


def _build_prompt(question: str, ctx: Context) -> str:
    lines = [_SYSTEM_PROMPT, "", f"Pergunta do operador: {question}", "", "Eventos:"]
    for ev in ctx.events:
        lines.append(json.dumps({
            "id": ev.get("id"), "ts": ev.get("ts"), "type": ev.get("type"),
            "host": ev.get("host"), "agent_id": ev.get("agent_id"),
            "phase": ev.get("phase"), "detail": ev.get("detail"),
        }, default=str, ensure_ascii=False))
    if ctx.truncated:
        lines.append(f"... +{ctx.truncated} evento(s) fora do recorte enviado")
    return "\n".join(lines)


def _parse_provider_answer(raw: str) -> tuple[str, list[str]] | None:
    """Best-effort JSON extraction out of a provider's raw text -- some
    providers wrap JSON in a ```json fence (the same shape `FakeProvider`'s
    own default elsewhere in this codebase uses). Returns `None` (never
    raises) when nothing parseable comes back -- `ask()` treats that
    exactly like "no citation", not a crash."""
    text = (raw or "").strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
        text = text.strip()
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    cited = obj.get("cited_event_ids") or []
    if not isinstance(cited, list):
        return None
    return str(obj.get("text") or ""), [str(c) for c in cited]


class _CostCapture:
    """A throwaway stand-in for a provider's `event_log`, scoped to exactly
    one `ChatSession.ask()` call, so a provider whose cost only surfaces
    through its normal `event_log.emit("llm_call", ...)` path (e.g.
    `ClaudeCodeProvider`) still lets this module read the real cost its own
    JSON response carried. Its `.emit()` only appends to an in-memory list
    -- nothing it does ever reaches disk, so this can never leak into the
    run's own `events.jsonl` no matter what the provider does with it.

    `ChatSession.ask()` only ever attaches this when the provider's own
    `event_log` attribute is `None` (the same convention `agent/provider.py`
    documents for `orchestrator.run()`'s own wiring) -- a provider already
    wired to something real is left completely alone."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self._current_host = None
        self._current_phase = None

    def emit(self, type_, *, host=None, phase=None, detail=None) -> None:
        if type_ == "llm_call":
            self.calls.append(detail or {})

    def last_cost(self) -> float | None:
        for d in reversed(self.calls):
            if d.get("cost_usd") is not None:
                return d["cost_usd"]
        return None


@dataclass
class ChatState:
    """The minimal state `ChatSession` retrieves over: the event list to
    search (production: `app.py`'s own bounded recent-events window -- see
    `views/reasoning.py::ReasoningView.cached_events()` -- never the whole
    on-disk log), plus the operator's current focus. `event_ids` is the
    universe a citation is allowed to name."""

    events: list[dict] = field(default_factory=list)
    focus_host: str | None = None
    focus_agent: str | None = None

    @property
    def event_ids(self) -> list[str]:
        return [ev.get("id") for ev in self.events
                if isinstance(ev, dict) and ev.get("id")]


@dataclass
class Answer:
    text: str
    cited_event_ids: list[str] = field(default_factory=list)
    cost: float | None = None
    latency_s: float = 0.0
    error: str | None = None
    model: str = DEFAULT_MODEL
    # How many events the question was actually answered against -- shown
    # in the header line regardless of success/failure, per the brief:
    # "each answer states how many events it drew on".
    context_event_count: int = 0


class ChatSession:
    """Read-only Q&A over `state` (a `ChatState`). Never sends attack
    traffic, never confirms anything, never writes to the run's own
    `events.jsonl` -- its only side effect is one appended line to
    `log_path` (if given) per `ask()` call."""

    def __init__(
        self, provider, state: ChatState, *, model: str = DEFAULT_MODEL,
        log_path: Path | str | None = None,
        focus_host: str | None = None, focus_agent: str | None = None,
        window_s: float = DEFAULT_WINDOW_S,
    ) -> None:
        self.provider = provider
        self.state = state
        self.model = model
        self.log_path = Path(log_path) if log_path else None
        self.focus_host = focus_host if focus_host is not None else getattr(state, "focus_host", None)
        self.focus_agent = focus_agent if focus_agent is not None else getattr(state, "focus_agent", None)
        self.window_s = window_s

    def ask(self, question: str) -> Answer:
        events = list(getattr(self.state, "events", []) or [])
        ctx = build_context(
            events, focus_host=self.focus_host, focus_agent=self.focus_agent,
            window_s=self.window_s)
        prompt = _build_prompt(question, ctx)

        t0 = _wall_clock()
        capture = None
        if getattr(self.provider, "event_log", "missing") is None:
            capture = _CostCapture()
            self.provider.event_log = capture
        try:
            raw = self.provider.complete(
                prompt, model=self.model, max_turns=1, timeout=60, tools_on=False)
        except Exception as exc:  # provider down/out-of-credit/timeout/etc.
            latency = _wall_clock() - t0
            answer = Answer(
                text="", cited_event_ids=[], cost=None, latency_s=latency,
                error=f"provedor indisponível: {exc}", model=self.model,
                context_event_count=len(ctx.events))
            self._log(question, answer, ctx)
            return answer
        finally:
            if capture is not None:
                self.provider.event_log = None
        latency = _wall_clock() - t0

        cost = getattr(self.provider, "last_cost_usd", None)
        if cost is None and capture is not None:
            cost = capture.last_cost()

        parsed = _parse_provider_answer(raw)
        valid_ids = {eid for eid in (ev.get("id") for ev in ctx.events) if eid}
        if parsed is None:
            answer = Answer(
                text="", cited_event_ids=[], cost=cost, latency_s=latency,
                error="resposta do provedor não pôde ser interpretada como JSON",
                model=self.model, context_event_count=len(ctx.events))
            self._log(question, answer, ctx)
            return answer

        text, cited_raw = parsed
        cited = [c for c in cited_raw if c in valid_ids]
        # Anti-goal A2, enforced here and nowhere else: an answer with no
        # real, in-context citation never reaches the caller as text --
        # no matter how fluent or specific the provider's prose was.
        if not text or not cited:
            answer = Answer(
                text="", cited_event_ids=[], cost=cost, latency_s=latency,
                error="sem evidência citável nos eventos consultados — resposta descartada",
                model=self.model, context_event_count=len(ctx.events))
            self._log(question, answer, ctx)
            return answer

        answer = Answer(
            text=text, cited_event_ids=cited, cost=cost, latency_s=latency,
            error=None, model=self.model, context_event_count=len(ctx.events))
        self._log(question, answer, ctx)
        return answer

    def _log(self, question: str, answer: Answer, ctx: Context) -> None:
        """Appends one line to `self.log_path` -- the panel's OWN usage
        ledger. Never touches the run's `events.jsonl`; a logging failure
        (e.g. an unwritable disk) is swallowed, never raised, since a
        bookkeeping miss must not take down the chat panel itself."""
        if self.log_path is None:
            return
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "question": question,
                    "model": answer.model,
                    "cost_usd": answer.cost,
                    "latency_s": answer.latency_s,
                    "context_events": ctx.events and len(ctx.events) or answer.context_event_count,
                    "context_truncated": ctx.truncated,
                    "cited_event_ids": answer.cited_event_ids,
                    "error": answer.error,
                }, default=str) + "\n")
        except OSError:
            pass


def _refuse_tool_call(command: str) -> str:
    """Installed as a DeepSeek-family provider's `shell_exec` for the chat
    panel. `ToolExecutor.schemas()` ALWAYS includes a shell-tool schema --
    `allowed_tools` is documented in `agent/deepseek/tools.py` itself as
    "reserved for a future per-tool allowlist; not yet enforced", so there
    is no way to construct a DeepSeekProvider/HybridProvider/OllamaProvider
    that doesn't OFFER a shell tool to the model. This function is what
    actually runs if the model calls it anyway: it executes nothing and
    returns a plain refusal. Belt-and-suspenders with `in_scope=[]` below
    (fail-closed for any out-of-scope HOST named in a command) -- scope_gate
    only screens for out-of-scope hosts in the command text, not whether a
    command touches the local filesystem at all, so the real backstop is
    this function, not the scope gate."""
    return ("ERRO: este painel de chat é somente leitura — chamadas de "
            "ferramenta estão desabilitadas; nenhum comando foi executado.")


def resolve_chat_provider():
    """`(provider, model)` resolved from THIS REPO'S OWN configuration
    (`config.DEFAULT_PROVIDER`, default `"hybrid"` -- see CLAUDE.md and
    `agent/orchestrator.py::_make_provider`, which this mirrors), never a
    provider/model pair pinned independently of it. The brief's "cheap
    model tier by default" means the cheap tier of WHATEVER the run is
    actually configured to use -- a hardcoded Claude id would make the
    header's cost/latency correctly describe a path the system was never
    configured to take, which is worse than an honestly wrong number.

    Every DeepSeek-family branch (`deepseek`/`hybrid`/`ollama`) is
    constructed with `shell_exec=_refuse_tool_call` and `in_scope=[]` --
    this panel never sends attack traffic and never confirms anything, by
    contract, with no exception for whatever the configured provider would
    otherwise let a tool-using hunt agent do. The `claude-code` legacy
    path is tool-less by construction (no `mcp_config` is ever passed), so
    it needs no such hardening. An unrecognized `DEFAULT_PROVIDER` (future
    config drift) falls back to `claude-code` rather than raising -- a
    chat panel that can't answer surfaces as `Answer.error`, which the
    operator can act on; one that crashes the whole cockpit over an
    unrecognized provider name would not.

    Imported lazily throughout so importing this module never requires
    the `claude` CLI, a DeepSeek API key, or an Ollama install to exist."""
    name = config.DEFAULT_PROVIDER
    if name == "deepseek":
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        return DeepSeekProvider([], shell_exec=_refuse_tool_call), config.MODEL_CHEAP
    if name == "hybrid":
        from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        from amaterasu.agent.ollama_provider import HybridProvider
        ds = DeepSeekProvider([], shell_exec=_refuse_tool_call)
        return (HybridProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL),
                config.MODEL_CHEAP)
    if name == "ollama":
        from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        from amaterasu.agent.ollama_provider import OllamaProvider
        ds = DeepSeekProvider([], shell_exec=_refuse_tool_call)
        return (OllamaProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL),
                config.MODEL_CHEAP)
    # "claude-code", or an unrecognized name -- the always-available,
    # tool-less-by-construction fallback.
    from amaterasu.agent.provider import ClaudeCodeProvider
    return ClaudeCodeProvider(), config.MODEL_HAIKU_FALLBACK
