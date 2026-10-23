"""Deterministic Portuguese narration of run events.

Spec §7, Task 10. Zero LLM calls -- one registered renderer per event type,
a pure function `dict -> Paragraph`, falling back to a generic renderer for
every event type that has none so none of the run's ~58 types silently
vanish from the Reasoning view's narrative mode (the same "never drop a
type" rule `views/activity.py` already enforces for its own feed).

The cost decision (not revisited here): this is deterministic templating,
not an LLM call. It costs nothing while the operator merely watches, works
offline and under `--mock`, and is testable without a network. A later task
adds an LLM chat in the same view; this module is not that.

Voice: first person, AS THE AGENT ("Peguei o lead /v1/users/{id}...", never
third-person system reporting like "hunt agent dispatched"). That is the
entire point of this view versus a log with nicer words.

What this module took from `dashboard/frontend/src/explain.js` /
`eventDisplay.js`: the FIELD KNOWLEDGE of which `detail` keys matter per
event type (e.g. `battery_oracle.detail.tier`, `hunt_verdict.detail.outcome`,
`consult.detail.advice`/`reason`). What it deliberately did NOT take: their
VOICE -- those are third-person English UI labels for the web dashboard
(being retired in the last task of this plan); every sentence here is
written fresh in first-person Portuguese.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Literal

Tone = Literal["neutral", "weak", "stalled", "finding"]

# dict -> Paragraph, pure, never raises in practice (narrate() wraps the
# call anyway so one buggy renderer degrades to the generic one instead of
# crashing the whole narrative feed).
Renderer = Callable[[dict, "NarrationContext"], "Paragraph"]

REGISTRY: dict[str, Renderer] = {}


@dataclass
class Paragraph:
    """One rendered line of agent speech. `source_event_id` is what `↵`
    resolves back to the raw event that produced it (spec §7: narration
    must never become something the operator has to take on faith) --
    `None` only for a synthetic paragraph with no single backing event
    (`narrate_stall`'s caller may still pass one if it has a natural
    candidate, e.g. the agent's own last event)."""

    ts: str | None
    agent_id: str | None
    text: str
    tone: Tone
    source_event_id: str | None


@dataclass
class NarrationContext:
    """Context a renderer may need beyond the event itself. Every field
    has a safe default so a bare `NarrationContext()` works for the common
    case (a renderer that needs nothing but the event, or a test) -- a
    caller with real run state passes `apex`/`host` through if a future
    renderer needs them."""

    apex: str = ""


def register(event_type: str) -> Callable[[Renderer], Renderer]:
    """Decorator: `@register("hunt_start")` adds the function to
    `REGISTRY` under that event type. The same function can be decorated
    more than once for two types that share an identical shape."""

    def _deco(fn: Renderer) -> Renderer:
        REGISTRY[event_type] = fn
        return fn

    return _deco


# -- shared helpers -----------------------------------------------------------

_SNAKE = re.compile(r"\b[a-z0-9]+(?:_[a-z0-9]+)+\b")


def _humanize(value: object) -> str:
    """Strip identifier-looking snake_case tokens down to plain words
    ("out_of_scope" -> "out of scope") so a raw internal name never lands
    inside a Portuguese sentence as if it were prose."""
    return _SNAKE.sub(lambda m: m.group(0).replace("_", " "), str(value))


def _agent(ev: dict) -> str | None:
    return ev.get("agent_id") or ev.get("host")


def _p(ev: dict, text: str, tone: Tone = "neutral") -> Paragraph:
    return Paragraph(
        ts=ev.get("ts"), agent_id=_agent(ev), text=text, tone=tone,
        source_event_id=ev.get("id"),
    )


# -- registered renderers -----------------------------------------------------
# Priority order per the brief: battery_oracle, director, reflection,
# hunt_verdict, impact_check, policy_deny, consult, payload_forge,
# loop_detected, tool_degraded, lead_unreachable, human_needed -- plus
# hunt_start (pinned by the brief's own first test). Field knowledge below
# is read off the real emit() call sites (agent/strategist.py,
# agent/payload_forge.py, agent/orchestrator.py) and off
# `views/activity.py`'s describers, which already catalog the same fields
# for the Activity feed's third-person row -- reused here as field
# knowledge only, rewritten as first-person prose.


@register("hunt_start")
def _r_hunt_start(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    lead = d.get("lead") or "um lead sem nome"
    vclass = d.get("vuln_class")
    text = f"Peguei o lead {lead}"
    text += f", suspeita de {vclass}." if vclass else "."
    return _p(ev, text)


@register("battery_oracle")
def _r_battery_oracle(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    tier = d.get("tier", "?")
    scenario = _humanize(d.get("scenario") or d.get("class") or "o cenário")
    if tier == "strong":
        return _p(
            ev,
            f"Testei {scenario} na bateria determinística e a resposta prova "
            "o impacto — evidência forte, isso já entra confirmado no gate.",
            "finding",
        )
    if tier == "weak":
        return _p(
            ev,
            f"Testei {scenario} na bateria e a resposta é ambígua — não prova "
            "nada por si só, mas deixei como pista fraca pra aprofundar na "
            "caçada.",
            "weak",
        )
    return _p(
        ev,
        f"Testei {scenario} na bateria determinística e não vi nada que "
        "sustente a hipótese — descartei.",
    )


@register("director")
def _r_director(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    reprioritize = d.get("reprioritize") or []
    drop = d.get("drop") or []
    spawn = d.get("spawn") or 0
    call = d.get("call")
    parts: list[str] = []
    if reprioritize:
        parts.append(f"repriorizei {len(reprioritize)} lead(s)")
    if drop:
        parts.append(f"descartei {len(drop)} lead(s) que não iam dar em nada")
    if spawn:
        parts.append(f"abri {spawn} frente(s) nova(s)")
    body = "; ".join(parts) if parts else "mantive o plano como estava"
    suffix = f" (chamada de direção nº{call})" if call is not None else ""
    return _p(ev, f"Revisei a onda que terminou e decidi: {body}{suffix}.")


@register("reflection")
def _r_reflection(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    focus = d.get("focus")
    bet = d.get("impact_bet")
    text = "Parei pra refletir sobre o alvo."
    if focus:
        text += f" Minha nova teoria foca em {_humanize(focus)}."
    if bet:
        text += f" Minha aposta de impacto: {_humanize(bet)}."
    return _p(ev, text)


@register("hunt_verdict")
def _r_hunt_verdict(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    outcome = d.get("outcome", "?")
    lead_txt = f" {d['lead_key']}" if d.get("lead_key") else ""
    if outcome == "confirmed":
        return _p(
            ev, f"Fechei o lead{lead_txt}: confirmado. Impacto demonstrado, "
            "não é teórico.", "finding",
        )
    if outcome == "capped":
        return _p(
            ev, f"Fechei o lead{lead_txt} no limite de turnos — não deu pra "
            "provar nada antes do budget acabar.", "weak",
        )
    return _p(ev, f"Fechei o lead{lead_txt} sem confirmar nada ({_humanize(outcome)}).")


@register("impact_check")
def _r_impact_check(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    vclass = _humanize(d.get("vuln_class") or "esse candidato")
    verdict = d.get("verdict")
    conf = d.get("confidence")
    refused = d.get("refused")
    if refused:
        return _p(
            ev, f"Tentei validar o impacto de {vclass} com replay de "
            f"autorização, mas recusei: {_humanize(refused)}.", "weak",
        )
    conf_txt = f" (confiança {conf})" if conf is not None else ""
    if verdict:
        return _p(
            ev, f"Repeti a mesma requisição como outra identidade pra provar "
            f"{vclass}: o veredito é {_humanize(verdict)}{conf_txt}.", "finding",
        )
    return _p(
        ev, f"Repeti a mesma requisição como outra identidade pra provar "
        f"{vclass}, mas não saiu um veredito claro{conf_txt}.", "weak",
    )


@register("policy_deny")
def _r_policy_deny(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    reason = _humanize(d.get("reason") or d.get("action") or "fora do que posso fazer")
    return _p(
        ev, f"Fui bloqueado pelo gate de política: {reason}. Não insisti — "
        "regra é regra.", "weak",
    )


@register("consult")
def _r_consult(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    reason = _humanize(d["reason"]) if d.get("reason") else None
    advice = d.get("advice")
    text = "Travei e chamei o consultor sênior"
    if reason:
        text += f" ({reason})"
    text += "."
    if advice:
        text += f' A resposta: "{advice}"'
    return _p(ev, text)


@register("payload_forge")
def _r_payload_forge(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    vclass = _humanize(d.get("vuln_class") or "esse lead")
    n = d.get("n_scenarios")
    n_txt = n if n is not None else "alguns"
    if d.get("cache_hit"):
        return _p(
            ev, f"Já tinha payloads forjados pra {vclass} nesse alvo — "
            f"reaproveitei {n_txt} cenário(s) do cache.",
        )
    return _p(
        ev, f"Forjei {n_txt} cenário(s) de teste pra {vclass}, já descartando "
        "as variantes destrutivas antes de mandar qualquer uma.",
    )


@register("loop_detected")
def _r_loop_detected(ev: dict, ctx: NarrationContext) -> Paragraph:
    # `detail.kind` is deliberately not read -- it is an internal label
    # ("retry", "lead_cycle"), and no phrasing of it reads as prose rather
    # than a leaked identifier. The raw event is one `↵` away.
    return _p(
        ev, "Percebi que entrei em loop — repetindo a mesma coisa "
        "sem progresso. Vou parar antes de queimar mais budget com isso.",
        "stalled",
    )


@register("tool_degraded")
def _r_tool_degraded(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    tool = _humanize(d.get("tool", "a ferramenta"))
    return _p(
        ev, f"{tool} degradou — não está respondendo como deveria. Vou "
        "seguir sem contar com ela por agora.", "weak",
    )


@register("lead_unreachable")
def _r_lead_unreachable(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    lead = d.get("lead_key") or "esse lead"
    reason = _humanize(d.get("reason") or "não consegui alcançar")
    return _p(ev, f"Desisti de {lead}: {reason}.", "weak")


@register("human_needed")
def _r_human_needed(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    reason = _humanize(d.get("reason") or d.get("summary") or "preciso de uma decisão humana")
    return _p(ev, f"Parei e preciso de alguém aqui: {reason}.", "stalled")


# -- generic fallback ---------------------------------------------------------

def _generic(ev: dict, ctx: NarrationContext) -> Paragraph:
    """Every event type without a registered renderer still gets a readable
    paragraph -- this is what keeps the ~45 other types the run emits
    visible instead of silently dropped (the brief's binding constraint:
    "a type with no registered renderer falls to a generic renderer that
    still reads as prose and never returns None")."""
    etype = ev.get("type") or "desconhecido"
    # Deliberately NO detail keys/values here: a bare `k=v` dump is a log
    # line with prose around it. The honest phrasing is "I saw an event I
    # can't describe yet"; the raw event is one `↵` away.
    text = (
        f"Registrei um evento do tipo '{etype}' que eu ainda não sei "
        "descrever — o evento bruto está a um ↵ de distância."
    )
    return _p(ev, text)


# -- entry points --------------------------------------------------------------

def narrate(event: dict, ctx: NarrationContext) -> Paragraph | None:
    """One `Paragraph` for `event`, via its registered renderer or the
    generic fallback. `None` only for a non-dict `event` (defensive, never
    hit on a real `events.jsonl` line) -- a registered or fallback renderer
    always produces a `Paragraph`, per the brief's "never return None" rule
    for unmodelled types."""
    if not isinstance(event, dict):
        return None
    fn = REGISTRY.get(event.get("type") or "")
    if fn is None:
        return _generic(event, ctx)
    try:
        return fn(event, ctx)
    except Exception:
        # A renderer bug must degrade to the generic paragraph, never take
        # down the whole narrative feed for one malformed event.
        return _generic(event, ctx)


def narrate_all(events: list[dict], ctx: NarrationContext) -> list[Paragraph]:
    """`narrate()` over every event, in order, dropping only the
    defensive non-dict case."""
    out: list[Paragraph] = []
    for ev in events:
        p = narrate(ev, ctx)
        if p is not None:
            out.append(p)
    return out


_ACTIONS: dict[str, str] = {
    "mcp_retry": "tentar chamar uma ferramenta de novo depois de uma falha",
    "tool_run": "rodar uma ferramenta",
    "tool_call": "chamar uma ferramenta",
    "llm_call_start": "pedir uma resposta ao modelo — e ela não chegou",
    "llm_call": "receber uma resposta do modelo",
    "llm_call_aborted": "pedir algo ao modelo, mas a chamada foi abortada",
    "agent_dispatch": "abrir outro agente",
    "reasoning": "pensar sobre o próximo passo",
    "consult": "consultar o sênior",
    "hunt_start": "pegar um lead",
    "battery_oracle": "avaliar o resultado de um teste da bateria",
    "payload_forge": "forjar payloads de teste",
    "policy_deny": "esbarrar no gate de política",
    "tool_degraded": "notar uma ferramenta degradada",
}


def _describe_action(last_type: str) -> str:
    """What the agent DID, in words -- never the raw type token, except
    through the honest unknown-type phrasing."""
    known = _ACTIONS.get(last_type)
    if known:
        return known
    return f"registrar um evento do tipo '{last_type}' que eu não sei descrever ainda"


def _minutes(seconds: float) -> str:
    """Bounded Portuguese duration: minutes, then hours, then days, then a
    phrase -- same scale (and same reason) as `liveness.format_duration`.
    The name is historical; an unbounded "147320 minutos" in a stall
    paragraph was the same bug as the roster's "parado 147320m"."""
    m = int(round(seconds / 60))
    if m < 60:
        return f"{m} minuto" if m == 1 else f"{m} minutos"
    h = round(m / 60)
    if h < 48:
        return f"{h} hora" if h == 1 else f"{h} horas"
    d = round(h / 24)
    if d < 60:
        return f"{d} dia" if d == 1 else f"{d} dias"
    return "muito tempo"


def narrate_stall(
    agent_id: str, silent_for: float, last_type: str, *,
    source_event_id: str | None = None, ts: str | None = None,
) -> Paragraph:
    """A synthetic paragraph for an agent currently read as stalled by
    `liveness.compute_status` -- states the INFERENCE (it stopped) and its
    BASIS (how long, and what it last did), per the brief: the operator
    must be able to tell what the cockpit knows from what it infers.
    `ts` is the moment of the TRANSITION into stalled (so the caller can
    place the paragraph once, in chronological position, and just refresh
    `silent_for` in place on later ticks). `source_event_id` lets a caller
    link `↵` to the agent's own last real event; `None` is honest when
    there isn't one."""
    text = (
        f"Esse agente não fala nada há {_minutes(silent_for)}. A última "
        f"coisa que ele fez foi {_describe_action(last_type)}; depois disso, "
        "silêncio. Pelo que dá pra ver daqui, ele travou, não está pensando."
    )
    return Paragraph(
        ts=ts, agent_id=agent_id, text=text, tone="stalled",
        source_event_id=source_event_id,
    )


def narrate_ended(
    agent_id: str, silent_for: float, last_type: str, *, known: bool,
    source_event_id: str | None = None, ts: str | None = None,
) -> Paragraph:
    """The ended-run counterpart of `narrate_stall`. A stall paragraph
    claims an agent is stuck RIGHT NOW; on an ended run that claim is
    false, so this is the only thing narration may say about an agent
    that went quiet because the run is over: past tense, neutral tone,
    explicitly "not a stall". `known` says WHICH kind of ended it is --
    a recorded end-of-session marker (certain) or silence alone
    (inferred) -- because the operator must be able to tell what the
    cockpit knows from what it infers."""
    how = (
        "A execução foi encerrada (o fim de sessão está registrado)."
        if known else
        "A execução parece ter terminado (sem eventos há muito tempo e sem "
        "marcador de fim — isso é inferência, não registro)."
    )
    text = (
        f"{how} Esse agente ficou em silêncio desde {_minutes(silent_for)} "
        f"atrás, depois de {_describe_action(last_type)}. Isso é histórico, "
        "não um problema em curso."
    )
    return Paragraph(
        ts=ts, agent_id=agent_id, text=text, tone="neutral",
        source_event_id=source_event_id,
    )


def narrate_recovery(
    agent_id: str, silent_for: float, *,
    source_event_id: str | None = None, ts: str | None = None,
) -> Paragraph:
    """The other side of `narrate_stall`: a stalled agent spoke again.
    A NEW paragraph, so the operator reads the recovery instead of having
    to infer it from the stall paragraph merely stopping."""
    return Paragraph(
        ts=ts, agent_id=agent_id, tone="neutral",
        text=f"Esse agente voltou a falar depois de {_minutes(silent_for)} parado.",
        source_event_id=source_event_id,
    )
