"""Mini-bot: `explore_host()` — qwen-driven active exploration on top of
`perceive_think_act.run_loop` (Task 5/6).

The bot wanders a handful of screens first (to look human and to build a
feel for the app), then attempts one create -> view -> edit flow using
plausible-but-fake values it asks the model to generate itself (this module
never hardcodes field values). It never confirms anything; its two outputs
are purely advisory, written to the existing blackboard lists exactly like
every other producer:

- actions the loop actually executed (navigate/submit) are normalized via
  `crawl.to_endpoint`/`crawl.endpoint_key` -- same reuse pattern as
  `copilot.observe_once` -- tagged `discovered_via: "active_exploration"`
  (an additive key, the endpoint shape is otherwise unchanged) and pushed
  through `Subdomain.add_surface`.
- knowledge strings the loop surfaced become low-confidence (<=0.3),
  advisory `suspected` entries via `Subdomain.set_suspected`, the same
  confidence semantics as the js-heavy-route signal in triage.py: a note
  worth testing, never a confirmed vuln class.

Degrades cleanly: a `run_loop` "error" status never raises, it just reports
`status="error"` with zero surface/suspected written.
"""
from __future__ import annotations

from amaterasu.agent import crawl as crawl_mod
from amaterasu.agent.browser_backend import get_browser_backend
from amaterasu.agent.config import MODEL_CHEAP
from amaterasu.agent.perceive_think_act import RateTracker, default_jitter, run_loop

_WRITE_ACTIONS = ("navigate", "submit")
_SUBMIT_METHOD = "POST"
_NAVIGATE_METHOD = "GET"


def _build_goal(n_wander: int) -> str:
    return (
        "You are exploring a web application end to end, acting like a curious "
        "real user, not a scanner. "
        f"First, browse and visit other screens: wander at least {n_wander} "
        "distinct, in-scope screens or links before you try to create or change "
        "anything -- this builds a feel for the app and looks human. "
        "Once you have wandered, attempt ONE complete create -> view -> edit flow: "
        "find a form that creates something (an order, a comment, a profile field, "
        "etc.), fill it with a plausible-but-fake, realistic value you generate "
        "yourself (never leave a real person's data, never reuse a value you see "
        "already on the page), submit it, view the result, then try to edit it. "
        "While you do this, notice anything suspicious -- a price or role field "
        "that is editable with no visible bounds check, an id you can change to "
        "see someone else's data, a response that echoes back more than you sent "
        "-- and record it as new_knowledge in your own words. "
        "Stop once you have completed this one flow or if you get stuck."
    )


def _step_to_endpoint(step: dict) -> dict | None:
    decision = step.get("decision")
    action = getattr(decision, "action", None)
    target = getattr(decision, "target", None)
    if action not in _WRITE_ACTIONS or not target or not step.get("acted"):
        return None
    method = _SUBMIT_METHOD if action == "submit" else _NAVIGATE_METHOD
    ep = crawl_mod.to_endpoint({"method": method, "url": target})
    if ep is None:
        return None
    ep["discovered_via"] = "active_exploration"
    return ep


def _knowledge_to_suspected(fact: str) -> dict:
    return {
        "vuln_class": "business-logic",
        "signal": fact,
        "confidence": 0.3,
        "evidence": fact,
    }


def explore_host(host: str, *, scope_gate, provider, sd, auth_ctx=None,
                 event_log=None, backend_factory=get_browser_backend,
                 n_wander: int = 2, hammer_k: int = 3, hammer_window_s: float = 300,
                 no_progress_limit: int = 4, flow_cap: int = 1,
                 max_iterations: int = 25, run_loop_fn=run_loop,
                 agent_id: str | None = None, parent: str | None = None) -> dict:
    goal = _build_goal(n_wander)

    surface_added = 0
    suspected_added = 0
    last_result = None
    status = "stopped"
    why = "flow_cap exhausted without a completed flow"

    for _attempt in range(max(1, flow_cap)):
        result = run_loop_fn(
            host, goal, scope_gate=scope_gate, provider=provider,
            model_tier=MODEL_CHEAP, backend_factory=backend_factory,
            max_iterations=max_iterations, no_progress_limit=no_progress_limit,
            jitter_fn=default_jitter, rate_tracker=RateTracker(k=hammer_k,
                                                                 window_s=hammer_window_s),
            auth_ctx=auth_ctx, event_log=event_log,
            agent_id=agent_id, parent=parent,
        )
        last_result = result
        status = result.status
        why = result.why

        if result.status == "error":
            break

        seen: set = set()
        new_surface: list[dict] = []
        for step in result.steps or []:
            ep = _step_to_endpoint(step)
            if ep is None:
                continue
            key = crawl_mod.endpoint_key(ep)
            if key in seen:
                continue
            seen.add(key)
            new_surface.append(ep)
        if new_surface:
            sd.add_surface(new_surface)
            surface_added += len(new_surface)

        new_suspected = [_knowledge_to_suspected(fact) for fact in (result.knowledge or [])]
        if new_suspected:
            # Subdomain.set_suspected() is a full REPLACE of state["suspected"],
            # not a merge -- unlike add_surface, which dedup-appends. Read the
            # host's existing suspected list first and merge our new entries
            # into it (same merge idiom orchestrator.apply_directive_to_suspected
            # uses for mid-pipeline suspected updates) so we never clobber
            # triage's suspected signal for this host. Dedup on
            # (vuln_class, signal) so re-running the bot on the same host
            # doesn't pile up duplicate identical entries.
            existing = sd.state.get("suspected", []) or []
            seen_pairs = {(e.get("vuln_class"), e.get("signal")) for e in existing}
            merged_new = []
            for entry in new_suspected:
                pair = (entry.get("vuln_class"), entry.get("signal"))
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                merged_new.append(entry)
            if merged_new:
                sd.set_suspected(existing + merged_new)
                suspected_added += len(merged_new)

        if result.status == "completed":
            break

    return {
        "status": status,
        "surface_added": surface_added,
        "suspected_added": suspected_added,
        "why": why,
    }
