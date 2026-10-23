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
    scenario = d.get("scenario") or d.get("class") or "o cenário"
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
    trigger = d.get("trigger")
    text = "Parei pra refletir sobre o alvo"
    if trigger:
        text += f" (motivo: {trigger})"
    text += "."
    if focus:
        text += f" Minha nova teoria foca em {focus}."
    if bet:
        text += f" Minha aposta de impacto: {bet}."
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
    return _p(ev, f"Fechei o lead{lead_txt} sem confirmar nada: {outcome}.")


@register("impact_check")
def _r_impact_check(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    vclass = d.get("vuln_class") or "esse candidato"
    verdict = d.get("verdict")
    conf = d.get("confidence")
    refused = d.get("refused")
    if refused:
        return _p(
            ev, f"Tentei validar o impacto de {vclass} com replay de "
            f"autorização, mas recusei: {refused}.", "weak",
        )
    conf_txt = f" (confiança {conf})" if conf is not None else ""
    if verdict:
        return _p(
            ev, f"Repeti a mesma requisição como outra identidade pra provar "
            f"{vclass}: o veredito é {verdict}{conf_txt}.", "finding",
        )
    return _p(
        ev, f"Repeti a mesma requisição como outra identidade pra provar "
        f"{vclass}, mas não saiu um veredito claro{conf_txt}.", "weak",
    )


@register("policy_deny")
def _r_policy_deny(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    reason = d.get("reason") or d.get("action") or "fora do que posso fazer"
    return _p(
        ev, f"Fui bloqueado pelo gate de política: {reason}. Não insisti — "
        "regra é regra.", "weak",
    )


@register("consult")
def _r_consult(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    reason = d.get("reason")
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
    vclass = d.get("vuln_class") or "esse lead"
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
    d = ev.get("detail") or {}
    kind = d.get("kind", "repetição")
    return _p(
        ev, f"Percebi que entrei em loop ({kind}) — repetindo a mesma coisa "
        "sem progresso. Vou parar antes de queimar mais budget com isso.",
        "stalled",
    )


@register("tool_degraded")
def _r_tool_degraded(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    tool = d.get("tool", "a ferramenta")
    return _p(
        ev, f"{tool} degradou — não está respondendo como deveria. Vou "
        "seguir sem contar com ela por agora.", "weak",
    )


@register("lead_unreachable")
def _r_lead_unreachable(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    lead = d.get("lead_key") or "esse lead"
    reason = d.get("reason") or "não consegui alcançar"
    return _p(ev, f"Desisti de {lead}: {reason}.", "weak")


@register("human_needed")
def _r_human_needed(ev: dict, ctx: NarrationContext) -> Paragraph:
    d = ev.get("detail") or {}
    reason = d.get("reason") or d.get("summary") or "preciso de uma decisão humana"
    return _p(ev, f"Parei e preciso de alguém aqui: {reason}.", "stalled")


# -- generic fallback ---------------------------------------------------------

def _generic(ev: dict, ctx: NarrationContext) -> Paragraph:
    """Every event type without a registered renderer still gets a readable
    paragraph -- this is what keeps the ~45 other types the run emits
    visible instead of silently dropped (the brief's binding constraint:
    "a type with no registered renderer falls to a generic renderer that
    still reads as prose and never returns None")."""
    etype = ev.get("type") or "evento desconhecido"
    d = ev.get("detail") or {}
    if d:
        bits = ", ".join(f"{k}={d[k]}" for k in sorted(d)[:3])
        text = (
            f"Aconteceu um evento do tipo '{etype}' que eu ainda não sei "
            f"narrar bem — pelo detalhe que tenho: {bits}."
        )
    else:
        text = (
            f"Aconteceu um evento do tipo '{etype}', sem detalhe — não tenho "
            "muito pra contar sobre ele."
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


def narrate_stall(
    agent_id: str, silent_for: float, last_type: str, *,
    source_event_id: str | None = None,
) -> Paragraph:
    """A synthetic paragraph for an agent currently read as stalled by
    `liveness.compute_status` -- states the INFERENCE (it stopped) and its
    BASIS (how long, and what it last tried), per the brief: the operator
    must be able to tell what the cockpit knows from what it infers.
    `source_event_id` lets a caller still link `↵` to the agent's own last
    real event when it has one; `None` is honest when there isn't one."""
    minutes = int(round(silent_for / 60))
    text = (
        f"Esse agente não fala nada há {minutes} minutos. A última coisa "
        f"que ele tentou foi {last_type}, e não ouvi mais nada depois disso. "
        "Pelo que dá pra ver daqui, ele travou, não está pensando."
    )
    return Paragraph(
        ts=None, agent_id=agent_id, text=text, tone="stalled",
        source_event_id=source_event_id,
    )
