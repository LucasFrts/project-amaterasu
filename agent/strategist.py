"""The Strategist: a persistent offensive theory of the target (spec §3). It
reflects on deterministic triggers, produces a TargetTheory, persists it to
RunMemory, and hands the hunter a directed briefing. It NEVER confirms and NEVER
sends attack traffic — the reflection is a read-only completion; confirmation
stays with the deterministic validate/replay/scope layers."""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from amaterasu.agent.config import (DISTILL_MIN_REFLECTIONS, MODEL_HEAVY,
                                     RECALL_K, STRATEGIST_FLOOR_SECONDS,
                                     THEORY_MAX_SPAWN,
                                     strategist_budget)
from amaterasu.agent.dispatch import run_agent as _default_run_agent
from amaterasu.agent.memory.record import MemoryRecord
from amaterasu.agent.memory.recall import recall as _default_recall


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class TargetTheory:
    hypotheses: list[dict] = field(default_factory=list)
    strategy: dict = field(default_factory=dict)
    impact_bet: dict = field(default_factory=dict)
    next_leads: list[dict] = field(default_factory=list)

    @classmethod
    def from_reply(cls, data) -> "TargetTheory | None":
        if not isinstance(data, dict):
            return None
        if not any(k in data for k in ("hypotheses", "strategy", "impact_bet", "next_leads")):
            return None
        hyps = data.get("hypotheses")
        strat = data.get("strategy")
        bet = data.get("impact_bet")
        raw_leads = data.get("next_leads")
        leads = [x for x in raw_leads if isinstance(x, dict)][:THEORY_MAX_SPAWN] \
            if isinstance(raw_leads, list) else []
        return cls(
            hypotheses=hyps if isinstance(hyps, list) else [],
            strategy=strat if isinstance(strat, dict) else {},
            impact_bet=bet if isinstance(bet, dict) else {},
            next_leads=leads,
        )

    def _focus(self) -> str:
        return str(self.strategy.get("focus_class", "")).strip()

    def boost_class(self) -> str:
        return str(self.strategy.get("focus_class", "")).strip()

    def drop_classes(self) -> set[str]:
        dp = self.strategy.get("deprioritized", [])
        return {str(c).strip().lower() for c in dp if str(c).strip()} \
            if isinstance(dp, list) else set()

    def attack_hypothesis_pairs(self, limit: int = 3) -> list[tuple[dict, str]]:
        """(hypothesis dict, attack-idea string) pairs — "what to try next + why",
        distinct from the gate-status probe ledger. A hypothesis with no concrete
        next_move is dropped (a status note, not an idea). Pure rendering of
        reasoning the reflection already produced, so it costs no extra LLM call."""
        out: list[tuple[dict, str]] = []
        for h in (self.hypotheses or []):
            if not isinstance(h, dict):
                continue
            claim = str(h.get("claim", "")).strip()
            move = str(h.get("next_move", "")).strip()
            if not claim or not move:
                continue
            vc = str(h.get("vuln_class", "")).strip()
            conf = h.get("confidence")
            tag = f"[{vc}] " if vc else ""
            suffix = f" (confidence {conf})" if conf is not None else ""
            out.append((h, f"{tag}{claim} → try: {move}{suffix}"))
            if len(out) >= max(1, limit):
                break
        return out

    def attack_hypotheses(self, limit: int = 3) -> list[str]:
        return [idea for _, idea in self.attack_hypothesis_pairs(limit)]

    def briefing(self) -> str:
        focus = self._focus()
        why = str(self.strategy.get("why", "")).strip()
        bet_claim = str(self.impact_bet.get("claim", "")).strip()
        bet_need = str(self.impact_bet.get("needs_to_confirm", "")).strip()
        ideas = self.attack_hypotheses()
        if not focus and not bet_claim and not ideas:
            return ""
        lines = ["BRIEFING (from the Strategist — your current theory of this target):"]
        if focus:
            lines.append(f"- directive: focus {focus}"
                         + (f" because {why}" if why else ""))
        if bet_claim:
            lines.append(f"- impact_bet to prove: {bet_claim}"
                         + (f" — confirm by: {bet_need}" if bet_need else ""))
        if ideas:
            lines.append("- hypotheses to test next (attack idea + expected oracle):")
            lines.extend(f"    * {idea}" for idea in ideas)
        return "\n".join(lines) + "\n"

    def to_record(self, host: str, ts: str) -> MemoryRecord:
        return MemoryRecord(
            host=host or "",
            vuln_class=self._focus(),
            kind="reflection",
            claim=self._focus() or "theory",
            text=json.dumps({
                "hypotheses": self.hypotheses,
                "strategy": self.strategy,
                "impact_bet": self.impact_bet,
            }, default=str, sort_keys=True)[:800],
            ts=ts or "",
        )


class StrategistLedger:
    """Deterministic gating for reflections: proportional budget + floor between
    reflections + ceiling of one per lead + a state-hash dedup so an unchanged
    blackboard never re-reflects. Mirrors ConsultLedger; zero LLM."""

    def __init__(self, live_hosts: int, *, budget: int | None = None,
                 floor_seconds: int = STRATEGIST_FLOOR_SECONDS,
                 clock=time.monotonic):
        self.remaining = budget if budget is not None else strategist_budget(live_hosts)
        self._floor = floor_seconds
        self._clock = clock
        self._last_ts: float | None = None
        self._last_hash: str | None = None
        self._reflected_leads: set[str] = set()

    def should_reflect(self, *, trigger: str, state_hash: str,
                       lead_key: str, now: float | None = None) -> bool:
        if not trigger or self.remaining <= 0:
            return False
        if lead_key in self._reflected_leads:
            return False
        if self._last_hash is not None and state_hash == self._last_hash:
            return False
        now = self._clock() if now is None else now
        if self._last_ts is not None and (now - self._last_ts) < self._floor:
            return False
        return True

    def record(self, *, state_hash: str, lead_key: str,
               now: float | None = None) -> None:
        self.remaining -= 1
        self._last_ts = self._clock() if now is None else now
        self._last_hash = state_hash
        self._reflected_leads.add(lead_key)


def _identity_line(st: dict) -> str:
    """What the target actually IS, from the fingerprint — the one thing the digest
    used to omit entirely. Without it a reflection invented an application (bets
    about "Scoold" and H2 stacked queries on a Node/SQLite target), and every hunt
    brief downstream inherited that fiction. An explicit "unknown" matters: silence
    reads to an LLM as freedom to assume."""
    fp = (st.get("fingerprint") or {}) if isinstance(st.get("fingerprint"), dict) else {}
    server = fp.get("server") if isinstance(fp.get("server"), dict) else {}
    title = str((server or {}).get("title") or "").strip()
    tech = (server or {}).get("tech")
    if isinstance(tech, str):
        tech = [tech]
    tech = [str(t) for t in (tech or []) if str(t).strip()][:8]
    if not title and not tech:
        return "APP=unknown (no fingerprint yet — do not assume a stack)"
    return f"APP={title or 'unknown'} STACK={tech or 'unknown'}"


def state_digest(sd_state: dict) -> str:
    """Deterministic compact summary of a host's blackboard state — the pull input
    to a reflection AND the basis for the dedup state-hash (spec §3.2)."""
    st = sd_state or {}
    conf = len(st.get("confirmed", []) or [])
    cand = len(st.get("candidates", []) or [])
    hyps = [str(h.get("vuln_class", "") or "")
            + (f":{h.get('reason','')}" if h.get("reason") else "")
            for h in (st.get("hypotheses", []) or [])]
    kills = [str(p.get("vuln_class", "") or "")
             for p in (st.get("probe_memory", []) or [])
             if p.get("verdict") == "killed"]
    susp = [str(s.get("vuln_class", "") or "") for s in (st.get("suspected", []) or [])]
    return (f"{_identity_line(st)}\n"
            f"CONFIRMED={conf} CANDIDATES={cand}\n"
            f"OPEN_HYPOTHESES={sorted(hyps)}\n"
            f"RECENT_KILLS={sorted(set(kills))}\n"
            f"SUSPECTED={susp}")


def _render_hits(recall_hits: list[dict]) -> str:
    if not recall_hits:
        return "(memory empty this run)"
    lines = []
    for h in recall_hits:
        tier = h.get("tier", "run")
        stale = " [stale]" if h.get("stale") else ""
        lines.append(f"- ({tier}{stale}) {str(h.get('claim',''))[:100]}")
    return "\n".join(lines)


def reflect_body(host: str, digest: str, recall_hits: list[dict]) -> str:
    return (
        f"You are maintaining the offensive theory of target host {host}.\n"
        "You NEVER confirm a finding and you NEVER send traffic — you reason and "
        "direct the hunter. Confirmation is the deterministic validator's job.\n\n"
        f"CURRENT BLACKBOARD STATE (deterministic truth):\n{digest}\n\n"
        f"WHAT MEMORY RECALLS (retrieval-mediated — a `[stale]` hit is from an older "
        f"run, re-check not trust):\n{_render_hits(recall_hits)}\n\n"
        "Update the theory. Return a single ```json``` object with this shape:\n"
        '{"hypotheses":[{"claim":str,"vuln_class":str,"evidence_for":str,'
        '"evidence_against":str,"confidence":number,"next_move":str}],'
        '"strategy":{"focus_class":str,"why":str,"deprioritized":[str]},'
        '"impact_bet":{"claim":str,"needs_to_confirm":str},'
        '"next_leads":[{"host":str,"url":str,"param":str,"vuln_class":str,"why":str}]}\n'
        "Each hypothesis is a REAL attack idea, not a status note: its `next_move` MUST "
        "name the concrete thing to try next — the injection point (url+param), the "
        "technique/payload, and the EXPECTED ORACLE that would confirm it (what a success "
        "looks like). Tag each with its `vuln_class`.\n"
        "Pick ONE focus_class the hunter should pursue next and the impact_bet worth "
        "proving. In next_leads, name at most a few CONCRETE probes to hunt next — each "
        "may target ANY in-scope host you already have evidence for. Be concrete and short."
    )


def direct_wave_body(host: str, digest: str, wave_outcomes: list[dict]) -> str:
    import json as _json
    return (
        f"You are the offensive director for {host}. A parallel wave of per-class hunt "
        f"agents just finished. Review the outcomes and the target state, then return a "
        f"plan for the NEXT wave. Do NOT send traffic; you only steer.\n\n"
        f"WAVE OUTCOMES: {_json.dumps(wave_outcomes)[:1500]}\n\n"
        f"TARGET STATE DIGEST:\n{digest}\n\n"
        f"Reply with a single ```json``` object: {{\"reprioritize\": [vuln_class...], "
        f"\"drop\": [vuln_class...], \"spawn\": [{{\"url\":..,\"host\":\"{host}\","
        f"\"param\":..,\"vuln_class\":..}}...], \"direct_lead\": {{same shape}}|null, "
        f"\"deepen\": [vuln_class...]}}. Ground every choice in the state/outcomes; "
        f"empty arrays if no change is warranted.")


def distill_body(apex_host: str, memory_hits: list[dict]) -> str:
    lines = "\n".join(f"- {str(h.get('claim',''))[:120]}" for h in memory_hits) \
        or "(no reflections recorded)"
    return (
        f"You are closing out a hunt run on {apex_host}. Below is this run's working "
        f"memory (hypotheses, dead-ends, findings):\n{lines}\n\n"
        "Distill ONLY what is worth remembering for the NEXT run of this same target: "
        "durable dead-ends (with why), still-open high-value hypotheses, confirmed "
        "weaknesses. Drop run-specific noise. Return a ```json``` array of objects "
        '{"claim":str,"vuln_class":str,"text":str}. Keep it short and concrete.')


class Strategist:
    """Event-driven reasoning loop (spec §3). Fires on a deterministic trigger,
    pulls state + memory, runs ONE read-only reflection, persists the theory to
    RunMemory, and exposes a directed briefing. Fail-safe: any error → no theory,
    the hunt continues untouched."""

    def __init__(self, *, provider, in_scope, run_store, target_store,
                 memory_writer, model=None, ledger, elog=None,
                 run_agent_fn=_default_run_agent, recall_fn=_default_recall,
                 thinking=None):
        self.provider = provider
        self.in_scope = in_scope
        self.run_store = run_store
        self.target_store = target_store
        self.memory_writer = memory_writer
        self.model = model or MODEL_HEAVY
        self.ledger = ledger
        self.elog = elog
        self._run_agent = run_agent_fn
        self._recall = recall_fn
        self._thinking = thinking
        self.current_theory = None
        self._reflections = 0
        self._director_calls = 0

    def current_briefing(self) -> str:
        return self.current_theory.briefing() if self.current_theory else ""

    def consult(self, consult_fn, *args, **kwargs):
        """Own the senior-consult invocation (spec §3.6) WITHOUT changing its
        gating, shadow side-car, or result. The Strategist delegates to the
        existing _run_consult and returns its candidates verbatim; it only records
        that a consult happened so a later reflection can weigh the dead-end."""
        result = consult_fn(*args, **kwargs)
        try:
            self._last_consult = {"n": getattr(self, "_consult_count", 0) + 1}
            self._consult_count = self._last_consult["n"]
        except Exception:
            pass
        return result

    def reflect(self, host, sd_state, *, trigger, lead_key, app_fingerprint=""):
        try:
            digest = state_digest(sd_state)
            state_hash = hashlib.sha256(digest.encode("utf-8")).hexdigest()
            if not self.ledger.should_reflect(
                    trigger=trigger, state_hash=state_hash, lead_key=lead_key):
                return None
            focus = ""
            for h in (sd_state or {}).get("suspected", []) or []:
                focus = str(h.get("vuln_class", "") or ""); break
            query = f"{host} {focus} open hypotheses dead ends".strip()
            try:
                hits = self._recall(query, run_store=self.run_store,
                                    target_store=self.target_store, k=RECALL_K,
                                    current_app_fingerprint=app_fingerprint)
            except Exception:
                hits = []
            res = self._run_agent(
                "strategist", reflect_body(host, digest, hits), self.in_scope,
                provider=self.provider, model=self.model,
                thinking=self._thinking, tools_on=False)
            theory = TargetTheory.from_reply(
                res.get("data") if isinstance(res, dict) else None)
            if theory is None:
                return None
            self.ledger.record(state_hash=state_hash, lead_key=lead_key)
            self.current_theory = theory
            self._reflections += 1
            if self.memory_writer is not None:
                try:
                    self.memory_writer.store.add([theory.to_record(host, _now_iso())])
                except Exception as exc:
                    print(f"strategist: reflection persist failed ({exc}) — skipped")
            if self.elog is not None:
                try:
                    self.elog.emit("reflection", host=host, phase="hunt",
                                   detail={"focus": theory.strategy.get("focus_class", ""),
                                           "impact_bet": theory.impact_bet.get("claim", ""),
                                           "trigger": trigger})
                except Exception as exc:
                    print(f"strategist: reflection emit failed ({exc}) — skipped")
                # Surface the theory's ideation as `hypothesis` events carrying REAL
                # attack-idea text (idea + vuln_class + confidence, source=strategist),
                # distinct from the orchestrator's gate-status hypothesis ledger
                # ({vuln_class, reason}). No extra LLM call — the reflection already
                # produced these; they are advisory (brief the hunter), never a
                # confirmation.
                try:
                    for hd, idea in theory.attack_hypothesis_pairs():
                        self.elog.emit(
                            "hypothesis", host=host, phase="hunt",
                            detail={"source": "strategist", "idea": idea,
                                    "vuln_class": str(hd.get("vuln_class", "")
                                                      or theory.strategy.get("focus_class", "")),
                                    "confidence": hd.get("confidence"),
                                    "trigger": trigger})
                except Exception as exc:
                    print(f"strategist: hypothesis emit failed ({exc}) — skipped")
            return theory
        except Exception as exc:   # spec §6 — the reasoning layer is never load-bearing
            print(f"strategist: reflect failed ({exc}) — hunt continues without a new theory")
            return None

    def direct_wave(self, host, sd_state, wave_results, *, budget):
        """Review a completed wave (its results + current theory + memory) and return a
        WavePlan for the next wave, or None. Bounded by `budget` director calls/run;
        beyond budget -> None (degrade to pure worklist order). Never raises."""
        if budget is not None and self._director_calls >= budget:
            return None
        try:
            digest = state_digest(sd_state)
            outcomes = [{"vuln_class": (r or {}).get("vuln_class", ""),
                         "outcome": (r or {}).get("outcome", "")}
                        for r in (wave_results or [])]
            res = self._run_agent(
                "strategist", direct_wave_body(host, digest, outcomes), self.in_scope,
                provider=self.provider, model=self.model,
                thinking=self._thinking, tools_on=False)
            data = res.get("data") if isinstance(res, dict) else None
            if not isinstance(data, dict):
                return None
            self._director_calls += 1
            plan = {"reprioritize": data.get("reprioritize") or [],
                    "drop": data.get("drop") or [],
                    "spawn": data.get("spawn") or [],
                    "direct_lead": data.get("direct_lead"),
                    "deepen": data.get("deepen") or []}
            if self.elog is not None:
                try:
                    self.elog.emit("director", host=host, phase="hunt",
                                   detail={"reprioritize": plan["reprioritize"],
                                           "drop": plan["drop"],
                                           "spawn": len(plan["spawn"]),
                                           "call": self._director_calls})
                except Exception:
                    pass
            return plan
        except Exception:
            return None

    def distill(self, *, confirmed_count: int, apex_host: str) -> int:
        """Run-end gated distill of this run's RunMemory into durable TargetMemory
        (spec §3.7). GATED so a low-signal run isn't worth the LLM call. NEVER
        raises — any error means nothing is written, the run's outcome is unaffected."""
        if self.target_store is None:
            return 0
        if confirmed_count < 1 and self._reflections < DISTILL_MIN_REFLECTIONS:
            return 0
        try:
            hits = []
            try:
                hits = self.run_store.search(f"{apex_host} theory hypotheses dead ends", 20)
            except Exception:
                hits = []
            res = self._run_agent(
                "strategist", distill_body(apex_host, hits), self.in_scope,
                provider=self.provider, model=self.model,
                thinking=self._thinking, tools_on=False)
            items = res.get("data") if isinstance(res, dict) else None
            if not isinstance(items, list):
                return 0
            recs = []
            for it in items:
                if not isinstance(it, dict):
                    continue
                recs.append(MemoryRecord(
                    host=apex_host, vuln_class=str(it.get("vuln_class", "")),
                    kind="target-theory", claim=str(it.get("claim", "") or "theory"),
                    text=str(it.get("text", ""))[:800], ts=_now_iso()))
            if recs:
                self.target_store.add(recs)
            if self.elog is not None:
                try:
                    self.elog.emit("distill", host=apex_host, phase="report",
                                   detail={"written": len(recs)})
                except Exception:
                    pass
            return len(recs)
        except Exception as exc:   # spec §6 — distill is never load-bearing
            print(f"strategist: distill failed ({exc}) — nothing written to TargetMemory")
            return 0
