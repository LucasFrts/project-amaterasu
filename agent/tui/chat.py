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
from amaterasu.agent.scope_gate import ScopeGate
from amaterasu.agent.tui import controls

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

# Task 17 (spec §8.1): the system prompt `ChatSession.propose()` uses instead
# of `_SYSTEM_PROMPT` above. Same read-only/cite-everything contract, PLUS
# the one new capability this task adds -- naming, never executing, a single
# action for the operator to confirm. The v1 allowlist is spelled out
# in-prompt so a well-behaved model self-restricts, but `_resolve_action()`
# is the REAL enforcement: a model that ignores this prompt and proposes
# anything else is refused by code below, never by trusting this text.
_PROPOSE_SYSTEM_PROMPT = (
    "Você é um painel de perguntas e respostas sobre uma execução de "
    "hunting automatizado. Responda SOMENTE com base nos eventos "
    "fornecidos abaixo -- nunca invente nada que não esteja neles. Toda "
    "resposta precisa citar os ids dos eventos que você realmente usou. "
    "Você NUNCA executa nada -- você só pode, no máximo, PROPOR uma única "
    "ação para o operador confirmar, e somente uma destas três: \"pause\" "
    "(pausar a execução), \"resume\" (retomar a execução) ou \"directive\" "
    "(dirigir a caça para um host, com classe de vulnerabilidade e dica "
    "opcionais). Nenhuma outra ação existe -- nunca proponha abandonar um "
    "lead, reiniciar um agente, ou qualquer outra coisa. Responda com JSON "
    "estrito, nada antes ou depois: "
    '{"text": "...", "cited_event_ids": ["...", "..."], '
    '"action": {"kind": "pause|resume|directive", "target": "...", '
    '"args": {"vuln_class": "...", "hint": "..."}, "summary_pt": "..."} '
    "ou null caso não haja proposta}. "
    "Se os eventos fornecidos não sustentam uma resposta, responda "
    '{"text": "", "cited_event_ids": [], "action": null}.'
)

# v1 scope (spec §8.1, this task's brief, verbatim): exactly these three.
# "abandon lead" and "restart agent" are deliberately excluded -- neither
# has an execution path today. Anything outside this tuple is dropped by
# `_resolve_action()` with a plain Portuguese explanation, never passed
# through regardless of how confidently the model proposed it.
ALLOWED_ACTION_KINDS = ("pause", "resume", "directive")


@dataclass
class ProposedAction:
    """An action proposed from chat -- NEVER executed by this module.
    `kind` is restricted to `ALLOWED_ACTION_KINDS`; `target` names the
    EXACT host/run the action would act on (a terminal has no undo, so
    the card this feeds must never be vague about what it touches);
    `args` carries kind-specific extras (`directive`'s `vuln_class`/
    `hint`); `summary_pt` is the model's own one-line Portuguese gloss,
    shown alongside the structured fields, never in place of them."""

    kind: str
    target: str
    args: dict = field(default_factory=dict)
    summary_pt: str = ""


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


def _build_prompt(question: str, ctx: Context, *, system_prompt: str = _SYSTEM_PROMPT) -> str:
    lines = [system_prompt, "", f"Pergunta do operador: {question}", "", "Eventos:"]
    for ev in ctx.events:
        lines.append(json.dumps({
            "id": ev.get("id"), "ts": ev.get("ts"), "type": ev.get("type"),
            "host": ev.get("host"), "agent_id": ev.get("agent_id"),
            "phase": ev.get("phase"), "detail": ev.get("detail"),
        }, default=str, ensure_ascii=False))
    if ctx.truncated:
        lines.append(f"... +{ctx.truncated} evento(s) fora do recorte enviado")
    return "\n".join(lines)


def _extract_json_obj(raw: str) -> dict | None:
    """Best-effort JSON-object extraction out of a provider's raw text --
    some providers wrap JSON in a ```json fence (the same shape
    `FakeProvider`'s own default elsewhere in this codebase uses). Returns
    `None` (never raises) when nothing parseable comes back. Shared by
    both `_parse_provider_answer()` and `_parse_provider_propose_answer()`
    below so the two never drift into parsing the same wire shape two
    different ways."""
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
    return obj if isinstance(obj, dict) else None


def _parse_provider_answer(raw: str) -> tuple[str, list[str]] | None:
    """`(text, cited_event_ids)` out of a provider's raw JSON text, or
    `None` (never raises) when nothing parseable comes back -- `ask()`
    treats that exactly like "no citation", not a crash."""
    obj = _extract_json_obj(raw)
    if obj is None:
        return None
    cited = obj.get("cited_event_ids") or []
    if not isinstance(cited, list):
        return None
    return str(obj.get("text") or ""), [str(c) for c in cited]


def _parse_provider_propose_answer(raw: str) -> tuple[str, list[str], dict | None] | None:
    """Same as `_parse_provider_answer()`, plus the raw (unvalidated)
    `action` dict a `propose()` call's provider may have attached. A
    malformed `action` (present but not a JSON object) degrades to "no
    action proposed" rather than failing the whole parse -- a model that
    gets the action shape wrong must never crash the narrative answer
    alongside it."""
    obj = _extract_json_obj(raw)
    if obj is None:
        return None
    cited = obj.get("cited_event_ids") or []
    if not isinstance(cited, list):
        return None
    action_raw = obj.get("action")
    if action_raw is not None and not isinstance(action_raw, dict):
        action_raw = None
    return str(obj.get("text") or ""), [str(c) for c in cited], action_raw


def _resolve_action(action_raw: dict | None) -> tuple[ProposedAction | None, str | None]:
    """Validates a provider's raw `action` dict against the v1 allowlist,
    in CODE -- this is the actual enforcement `_PROPOSE_SYSTEM_PROMPT`
    only asks the model to self-restrict to.

    Returns `(None, None)` when no action was proposed at all;
    `(ProposedAction, None)` for a well-formed proposal of an allowed
    kind; `(None, rejected_kind)` for anything else (an unsupported verb,
    or an allowed verb with no concrete target to show on a card) -- the
    caller turns that `rejected_kind` into a plain Portuguese refusal,
    in code, never by passing the raw proposal through."""
    if not action_raw:
        return None, None
    kind = action_raw.get("kind")
    if not isinstance(kind, str) or not kind:
        return None, "desconhecida"
    if kind not in ALLOWED_ACTION_KINDS:
        return None, kind
    target = str(action_raw.get("target") or "").strip()
    if not target:
        # An allowed verb with nothing concrete to act on names nothing a
        # card could show -- refused exactly like an unsupported verb.
        return None, kind
    args = action_raw.get("args")
    if not isinstance(args, dict):
        args = {}
    summary_pt = str(action_raw.get("summary_pt") or "")
    return ProposedAction(kind=kind, target=target, args=dict(args),
                           summary_pt=summary_pt), None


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

    def emit(self, type_, *, host=None, phase=None, detail=None,
             agent_id=None, parent=None) -> None:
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
    # Task 17: a `ProposedAction` the model named, for the operator to
    # confirm -- `None` from every `ask()` call (that method never parses
    # one) and from any `propose()` call where no action was proposed, was
    # rejected as out-of-v1-scope, or was malformed. Never executed by
    # this module; see `execute_confirmed_action()` below for the one path
    # that turns a CONFIRMED `ProposedAction` into a real effect.
    action: ProposedAction | None = None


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

    def propose(self, question: str) -> Answer:
        """Same retrieval/provider/citation pipeline as `ask()`, with ONE
        addition (Task 17, spec §8.1): the provider may also name a
        `ProposedAction` for the operator to confirm. Kept as its own
        method rather than a branch inside `ask()` so a caller that only
        ever wants read-only Q&A -- and must never see an action surface
        at all -- keeps calling `ask()`, entirely unaffected by this one.

        This method NEVER executes the action it returns. It only
        ever *names* one on `Answer.action`; turning a CONFIRMED action
        into a real effect is `execute_confirmed_action()`'s job, called
        from the UI only after the operator presses `↵` on the card."""
        events = list(getattr(self.state, "events", []) or [])
        ctx = build_context(
            events, focus_host=self.focus_host, focus_agent=self.focus_agent,
            window_s=self.window_s)
        prompt = _build_prompt(question, ctx, system_prompt=_PROPOSE_SYSTEM_PROMPT)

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
                text="", cited_event_ids=[], action=None, cost=None, latency_s=latency,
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

        parsed = _parse_provider_propose_answer(raw)
        valid_ids = {eid for eid in (ev.get("id") for ev in ctx.events) if eid}
        if parsed is None:
            answer = Answer(
                text="", cited_event_ids=[], action=None, cost=cost, latency_s=latency,
                error="resposta do provedor não pôde ser interpretada como JSON",
                model=self.model, context_event_count=len(ctx.events))
            self._log(question, answer, ctx)
            return answer

        text, cited_raw, action_raw = parsed
        cited = [c for c in cited_raw if c in valid_ids]
        action, rejected_kind = _resolve_action(action_raw)

        if rejected_kind is not None:
            # Dropped, in code, with a plain Portuguese explanation --
            # never passed through, regardless of how confidently the
            # model proposed it, and regardless of whether the narrative
            # text alongside it would have passed the citation gate below.
            explanation = (
                f'proposta de ação "{rejected_kind}" está fora do v1 '
                "(somente pause, resume e directive são suportados) — "
                "descartada."
            )
            answer = Answer(
                text=explanation, cited_event_ids=[], action=None, cost=cost,
                latency_s=latency, error=None, model=self.model,
                context_event_count=len(ctx.events))
            self._log(question, answer, ctx)
            return answer

        # Anti-goal A2, same as `ask()`: an answer with no real, in-context
        # citation never reaches the caller as text -- AND an action is
        # dropped right alongside it, never merely flagged. Reviewed and
        # rejected: showing the action anyway with a "no evidence" label
        # on the card. An operator approves a card because it names a
        # specific, plausible target; a warning label competes against
        # that plausibility at precisely the moment it is weakest -- a
        # concrete host in front of him and a one-key confirm. The cost of
        # dropping it outright is almost nothing (he asks again); an
        # ungrounded action is not a degraded action, it is a guess
        # wearing the same clothes as a conclusion, and the narrative it
        # came from was already judged unfit to display -- the action
        # must not get a door the text itself was refused.
        if not cited:
            answer = Answer(
                text="", cited_event_ids=[], action=None, cost=cost, latency_s=latency,
                error="sem evidência citável nos eventos consultados — resposta "
                      "descartada (uma proposta sem evidência é um palpite, não uma conclusão)",
                model=self.model, context_event_count=len(ctx.events))
            self._log(question, answer, ctx)
            return answer
        if not text:
            # Grounded but textless: ALSO no card. An action needs BOTH
            # requirements, each for its own reason -- evidence, because
            # an ungrounded proposal is a guess wearing the clothes of a
            # conclusion (the `not cited` branch above); and a narrative,
            # because the card's whole value is that the operator can
            # read WHY before pressing `enter`. Without it he approves a
            # verb and a hostname on trust, the very trust this cockpit
            # exists to stop asking for. The error says which one failed.
            answer = Answer(
                text="", cited_event_ids=cited, action=None, cost=cost,
                latency_s=latency,
                error="proposta descartada: a resposta citou evidência, mas veio sem "
                      "explicação — sem narrativa não há o que o operador ler antes de confirmar",
                model=self.model, context_event_count=len(ctx.events))
            self._log(question, answer, ctx)
            return answer

        answer = Answer(
            text=text, cited_event_ids=cited, action=action, cost=cost, latency_s=latency,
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


# -- confirmed-action execution (Task 17) ------------------------------------
#
# Everything above this line only ever NAMES a `ProposedAction`. The two
# functions below are the one seam that turns a CONFIRMED action into a
# real effect -- called from `app.py` only after the operator presses `↵`
# on the `ConfirmModal` card, never from `ChatSession` itself.

def _load_scope_gate(apex_dir: Path) -> ScopeGate:
    """The scope gate a `directive` action is checked against: THIS run's
    own recorded scope (`state.json`'s `scope.in`/`scope.out` -- the exact
    `in`/`out` pattern lists `orchestrator.py` itself builds `ScopeGate`
    from at hunt time, see `orchestrator.py:950`). Absent or malformed
    state degrades to an EMPTY `in_patterns` list, which is fail-closed --
    every host is refused -- the same posture `scope_gate.py` documents
    repo-wide: no scope file means no host is allowed, never "allow
    everything". A caller that already has a `ScopeGate` (e.g. a test, or
    a future caller that built one once per run) passes it in directly via
    `execute_confirmed_action(..., scope_gate=...)` instead of paying this
    file read on every confirmation."""
    apex_dir = Path(apex_dir)
    try:
        state = json.loads((apex_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    scope = state.get("scope") if isinstance(state, dict) else None
    scope = scope if isinstance(scope, dict) else {}
    in_patterns = scope.get("in") or []
    out_patterns = scope.get("out") or []
    return ScopeGate(list(in_patterns), list(out_patterns))


def log_action(log_path: Path | str | None, action: ProposedAction, *,
                 status: str, reason: str | None = None) -> None:
    """Appends one line to `log_path` (the SAME `cockpit.jsonl` usage
    ledger `ChatSession._log()` writes to -- never the run's own
    `events.jsonl`) for every action this module executes, refuses, OR
    rejects. `detail.origin == "chat"` is the explicit authorship this
    task's brief asks for -- every record this function writes carries
    it, success or refusal alike, so an operator reading the ledger can
    always tell a chat-originated action apart from anything the
    orchestrator itself logs. Swallows a write failure exactly like
    `ChatSession._log()` does -- a bookkeeping miss must not block (or
    appear to block) the action it is merely recording."""
    if log_path is None:
        return
    log_path = Path(log_path)
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "type": "chat_action",
                "detail": {
                    "origin": "chat",
                    "kind": action.kind,
                    "target": action.target,
                    "args": action.args,
                    "status": status,
                    "reason": reason,
                },
            }, default=str) + "\n")
    except OSError:
        pass


def execute_confirmed_action(
    action: ProposedAction, apex_dir: Path | str, *,
    scope_gate: ScopeGate | None = None,
    log_path: Path | str | None = None,
    run_ended: bool = False,
) -> dict:
    """Runs a CONFIRMED `ProposedAction` through the EXISTING control
    paths only (`controls.pause`/`resume`/`send_direction` -> `copilot_
    control.set_holder`/`directives.append_directive`) -- no new control
    channel, per this task's brief. Every call is logged with explicit
    authorship via `log_action()`, whatever the outcome.

    Three deterministic refusals, none of them an LLM judgment call:
      - `action.kind` outside `ALLOWED_ACTION_KINDS` -- defense in depth;
        `_resolve_action()` is supposed to have already dropped this
        before it ever reaches `Answer.action`, but this function never
        trusts a caller to have done that.
      - `run_ended` -- a confirmation that arrives after the run is over
        must not be silently executed as though it still had an effect;
        a "paused" run that has already finished is a false claim this
        function refuses to make real.
      - a `directive` naming an out-of-scope host -- THE scope gate stays
        sovereign here: `scope_gate.allows()` decides, in code, never the
        model's (or the confirm card's) own say-so. `pause`/`resume` carry
        no routing decision at all (they always act on `apex_dir`, the
        one run this whole session is attached to) so they have nothing
        for the scope gate to check.

    Returns `{"status": "executed"}` on success, or `{"status": <
    "rejected"|"refused">, "reason": <str>}` on any of the above --
    `app.py` reads `status`/`reason` straight into the status/error
    banner; it never has to re-derive why nothing happened."""
    apex_dir = Path(apex_dir)
    if action.kind not in ALLOWED_ACTION_KINDS:
        log_action(log_path, action, status="rejected", reason="fora do v1")
        return {"status": "rejected", "reason": "ação fora do v1"}
    if run_ended:
        log_action(log_path, action, status="refused", reason="run já terminou")
        return {"status": "refused", "reason": "a execução já terminou"}

    if action.kind == "pause":
        controls.pause(apex_dir)
    elif action.kind == "resume":
        controls.resume(apex_dir)
    elif action.kind == "directive":
        host = action.target
        gate = scope_gate if scope_gate is not None else _load_scope_gate(apex_dir)
        if not host or not gate.allows(host):
            log_action(log_path, action, status="refused", reason="host fora de escopo")
            return {"status": "refused", "reason": "host fora de escopo"}
        controls.send_direction(
            apex_dir, seed_host=host,
            vuln_class=action.args.get("vuln_class"), hint=action.args.get("hint"))

    log_action(log_path, action, status="executed")
    return {"status": "executed"}
