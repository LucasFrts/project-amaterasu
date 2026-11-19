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

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from amaterasu.agent import corpus as corpus_mod
from amaterasu.agent import crawl as crawl_mod
from amaterasu.agent.browser_backend import get_browser_backend
from amaterasu.agent.config import MODEL_CHEAP
from amaterasu.agent.targeturl import target_url
from amaterasu.agent.perceive_think_act import _resolve_in_scope_target, RateTracker, default_jitter, run_loop

_WRITE_ACTIONS = ("navigate", "submit")
_SUBMIT_METHOD = "POST"
_NAVIGATE_METHOD = "GET"


def _persist_explore_capture(apex_dir, host: str, row: dict) -> None:
    """Append one capture row to `<apex_dir>/replay/explore/<host>.jsonl`, deduped
    by (method, url). The row carries a `body_shape` (keys/types), NEVER a raw body.
    Best-effort — a persist failure never breaks the exploration loop."""
    try:
        d = Path(apex_dir) / "replay" / "explore"
        d.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(host)) or "host"
        f = d / f"{safe}.jsonl"
        key = (row.get("method"), row.get("url"))
        if f.exists():
            for line in f.read_text(encoding="utf-8").splitlines():
                try:
                    prev = json.loads(line)
                except Exception:
                    continue
                if (prev.get("method"), prev.get("url")) == key:
                    return
        with f.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    except Exception:
        pass


def _make_body_capturer(apex_dir, host: str, *, scope_gate):
    """Build an `on_request(backend, net_row)` hook for `run_loop`: for a write
    request the bot fired, fetch its body via the backend (CDP only — Lightpanda and
    agent-browser return no body, so on those it degrades to a no-op; the
    orchestrator therefore hands explore_bot a CDP backend when IIV is active), REDUCE IT TO body_shape at capture
    time (never persist the raw body — approach-A privacy finding), vet headers
    and redact the URL's query string, and persist the shape row. Fail-open
    throughout.

    Privacy invariant (security review F1/F2): the persisted row never carries a
    raw header VALUE or an unredacted query string. `_strip_identity_headers`
    only drops 7 well-known credential names (Cookie/Authorization/...) and
    would leave any other header's VALUE on disk (an STS token, a bespoke
    `apikey`/`X-Session` header) — exposure the consumer never needed anyway,
    since `corpus._vet_headers` (what actually reads this row, via
    `corpus.from_capture`) already reduces every header to its NAME mapped to
    "". So this hook applies that same reduction at persist time: `headers` is
    vetted NAMES only via `corpus._vet_headers`, with one deliberate exception —
    `Content-Type`'s own value is kept, because `corpus.py`'s own module
    docstring already carves content-type out as "parsed into its own field...
    never a credential", and the post-explore_bot IIV pass
    (`orchestrator._explore_iiv_records`) needs the real value to decide
    whether a captured body is JSON-shaped before it ever binds an
    `improper-input-validation` template to it. The URL goes through the same
    `_redact_query_creds` `crawl.to_instance` already applies to every other
    persisted replay instance, so a reset/share token or `api_key` in the
    query string never lands on disk either."""
    def on_request(backend, net_row: dict) -> None:
        url = (net_row or {}).get("url") or ""
        try:
            if not scope_gate.allows(url):
                return
        except Exception:
            return
        try:
            detail = backend.get_request(net_row.get("reqid")) or {}
        except Exception:
            return
        body = detail.get("body")
        if not body:
            return  # no request body (agent-browser backend, or a bodyless write)
        headers = detail.get("headers") or {}
        ct = next((v for k, v in headers.items()
                   if str(k).lower() == "content-type"), None)
        shape = corpus_mod._body_shape_for(ct, body)
        if not shape:
            return
        stored_headers, _had_credential = corpus_mod._vet_headers(headers)
        if ct:
            stored_headers["Content-Type"] = ct
        _persist_explore_capture(apex_dir, host, {
            "method": str(net_row.get("method", "")).upper(),
            "url": crawl_mod._redact_query_creds(url),
            "headers": stored_headers,
            "body_shape": shape,
            "captured_as": "",   # anon/explore → falsy → unauth (approach-A finding)
        })
    return on_request


def _build_goal(n_wander: int) -> str:
    return (
        "You are exploring a web application end to end, acting like a curious "
        "real user, not a scanner. "
        f"First, browse and visit other screens: wander at least {n_wander} "
        "distinct, in-scope screens or links before you try to create or change "
        "anything -- this builds a feel for the app and looks human. "
        "You do NOT know this app's URL structure -- do not guess or invent "
        "REST-ish paths (e.g. /products, /orders/123) and navigate straight to "
        "them; a guessed path usually lands on a dead or unrelated page. "
        "Instead, PREFER clicking a link or button that is ACTUALLY PRESENT and "
        "VISIBLE in the current captured DOM (by its uid or selector) -- use "
        "what you can see, not what you assume exists. "
        "Once you have wandered, attempt ONE complete create -> view -> edit flow: "
        "find a form that creates something (an order, a comment, a profile field, "
        "etc.). Creating something REQUIRES filling in the form, not just "
        "navigating to it -- navigation alone never creates anything. Use `type` "
        "to fill EACH relevant input field in that form with a plausible-but-fake, "
        "realistic value you generate yourself (never leave a real person's data, "
        "never reuse a value you see already on the page), then `submit` the form "
        "(or click its submit button) to actually send it, view the result, then "
        "try to edit it. "
        "While you do this, notice anything suspicious -- a price or role field "
        "that is editable with no visible bounds check, an id you can change to "
        "see someone else's data, a response that echoes back more than you sent "
        "-- and record it as new_knowledge in your own words. "
        "Stop once you have completed this one flow or if you get stuck."
    )


def _step_to_endpoint(step: dict, host: str | None = None) -> dict | None:
    # navigate only: a submit's target is a DOM uid, not an endpoint (its real
    # POST is captured by the on_request hook -> corpus). The URL recorded is the
    # RESOLVED absolute one, never the raw (possibly relative) decision target.
    decision = step.get("decision")
    action = getattr(decision, "action", None)
    target = getattr(decision, "target", None)
    if action != "navigate" or not target or not step.get("acted"):
        return None
    try:
        url = _resolve_in_scope_target(target, target_url(host) if host else None)
    except Exception:
        return None
    if not urlsplit(url).netloc:
        return None  # unresolved/host-less: not a real endpoint
    ep = crawl_mod.to_endpoint({"method": _NAVIGATE_METHOD, "url": url})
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
                 no_progress_limit: int = 4, flow_cap: int = 2,
                 max_iterations: int = 25, run_loop_fn=run_loop, apex_dir=None,
                 agent_id: str | None = None, parent: str | None = None,
                 min_acted_before_stop: int = 1, min_submits_before_stop: int = 1,
                 max_stop_rejections: int = 3) -> dict:
    goal = _build_goal(n_wander)
    # When an apex_dir is given, capture the request bodies of the writes the bot
    # fires (reduced to body_shape) so the post-explore_bot IIV battery pass can
    # bind. Inert without apex_dir — the hook stays None and run_loop no-ops it.
    on_request = (_make_body_capturer(apex_dir, host, scope_gate=scope_gate)
                  if apex_dir else None)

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
            auth_ctx=auth_ctx, event_log=event_log, on_request=on_request,
            agent_id=agent_id, parent=parent, in_scope_hint=host,
            min_acted_before_stop=min_acted_before_stop,
            min_submits_before_stop=min_submits_before_stop,
            max_stop_rejections=max_stop_rejections,
        )
        last_result = result
        status = result.status
        why = result.why

        if result.status == "error":
            break

        seen: set = set()
        new_surface: list[dict] = []
        for step in result.steps or []:
            ep = _step_to_endpoint(step, host)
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
