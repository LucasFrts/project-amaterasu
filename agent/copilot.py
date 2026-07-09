"""SP4 co-pilot spine (Slice 1): attach to the operator's live Chrome (via a
BrowserBackend), observe the authenticated surface READ-ONLY, harvest the
AuthContext, and produce advisory suggestions. The agent NEVER drives the session
this slice. Live paths (Chrome spawn, MCP attach, the observe loop) are seams;
observe/suggest/leak-gate logic is pure + offline-tested."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent import browser as B
from amaterasu.agent import copilot_control as ctl_mod
from amaterasu.agent import crawl as crawl_mod
from amaterasu.agent import rank as rank_mod
from amaterasu.agent import replay as replay_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent.config import COPILOT_MAX_STEPS, COPILOT_WALLCLOCK_S
from amaterasu.agent.dispatch import extract_json


def observe_once(backend, *, in_scope_fn, origin_apex, apex_dir,
                 session_name="copilot", save_fn=None, extra_sources=None) -> dict:
    """One read-only observation pass merging the primary backend + any extra
    TrafficSources (SP4 §4 Burp redundancy). Scope-tagged surface (dedup by
    endpoint_key ACROSS sources, out-of-scope kept-and-tagged); AuthContext harvested
    from the in-scope requests of ANY source (per-source detail fetch, since reqid
    namespaces differ). Persisted iff non-empty."""
    seen: set = set()
    surface: list[dict] = []
    detail_reqs: list[dict] = []
    for source in [backend, *(extra_sources or [])]:
        for r in source.observe_network() or []:
            ep = crawl_mod.to_endpoint(r)
            if ep is None:
                continue
            key = crawl_mod.endpoint_key(ep)
            if key in seen:
                continue
            seen.add(key)
            ep["in_scope"] = bool(in_scope_fn(ep["url"]))
            ep["url"] = crawl_mod._redact_query_creds(ep["url"])
            surface.append(ep)
            if ep["in_scope"]:
                try:
                    detail_reqs.append(source.get_request(r.get("reqid")))
                except Exception:
                    pass          # one bad detail never sinks the observation
    ctx = B.capture_session(detail_reqs, name=session_name, origin_apex=origin_apex)
    saved = None
    if ctx.get("cookies") or ctx.get("headers"):
        (save_fn or B.save_capture)(apex_dir, ctx)
        saved = session_name
    return {"surface": surface, "authcontext_saved": saved}


def suggest(surface, *, provider=None, query_fn=None) -> list[dict]:
    """Advisory probe cards for the operator (SP4 §7.1). Deterministic base:
    classify_endpoint over each IN-SCOPE endpoint (generic dropped), impact-ranked.
    Optional ONE bounded LLM enrich annotates `why`; any error falls back to the
    deterministic cards (fail-open — a missing suggestion is never fatal)."""
    cards: list[dict] = []
    for ep in surface or []:
        if not ep.get("in_scope"):
            continue
        cls = crawl_mod.classify_endpoint(ep)
        if cls.get("vuln_class") == "generic":
            continue
        params = ep.get("params") or []
        cards.append({"vuln_class": cls["vuln_class"], "url": ep.get("url", ""),
                      "param": params[0] if params else "",
                      "impact_tier": cls["impact_tier"], "rank_boost": cls["rank_boost"],
                      "why": "", "confidence": "lead"})
    cards = rank_mod.rank_surface(cards)
    if provider is not None and cards:
        try:
            cards = _enrich(cards, provider=provider, query_fn=query_fn)
        except Exception:
            pass       # fail-open: keep the deterministic cards
    return cards


def _enrich(cards, *, provider, query_fn):
    """One bounded LLM pass that fills each card's `why` from RAG intel. Best-effort;
    the caller wraps this in try/except (fail-open). Kept small + injected for tests."""
    from amaterasu.agent import analyst as analyst_mod
    classes = sorted({c["vuln_class"] for c in cards})
    intel = analyst_mod.analyze(" ".join(classes), query_fn=query_fn) if query_fn else []
    hint = "; ".join(str(i.get("title", ""))[:80] for i in intel[:3])
    for c in cards:
        c["why"] = hint or c["vuln_class"]
    return cards


def select_backend(driver, session_or_live):
    """Pick the BrowserBackend for the chosen driver. 'agent-browser' wraps an
    AgentBrowserSession; 'chrome-devtools' wraps a LiveBrowser (fallback)."""
    from amaterasu.agent.browser_backend import AgentBrowserBackend, CDPBackend
    if driver == "chrome-devtools":
        return CDPBackend(session_or_live)
    return AgentBrowserBackend(session_or_live)


def launch_operator_browser(apex, apex_dir, in_patterns, *, port=9223,
                            driver="agent-browser",
                            spawn_fn=None, leak_check_fn) -> int:
    """Spawn the operator's HEADFUL Chrome (egress proxy + remote-debug `port`) and
    GATE on the egress leak-test (safety §5.1). RAISES RuntimeError if the browser
    egresses the host IP — no leak-verified browser, no attach. spawn_fn is the live
    seam (real Chrome launch); leak_check_fn()->bool is injected (real = browser exit
    IP != host IP via egress_leak_ok). driver picks the spawn path (see
    _default_spawn)."""
    (spawn_fn or _default_spawn)(apex, apex_dir, in_patterns, port, driver=driver)
    if not leak_check_fn():
        raise RuntimeError(
            "copilot: operator browser egress LEAK — refusing to attach. The browser "
            "must exit through the proxy, not the host IP. Check the egress mesh "
            "(arsenal/docker/egress-up.sh) and BROWSER_PROXY.")
    return port


def _default_spawn(apex, apex_dir, in_patterns, port,
                   driver="agent-browser"):  # pragma: no cover - integration
    """Real headful Chrome spawn for the operator (egress-proxied, remote-debug on
    `port`). The operator logs in / passes bot-check by hand in this window.

    `driver="agent-browser"` (default) MUST spawn via `chrome_launch_argv` — the
    native google-chrome argv that actually opens a CDP port on `port` for
    agent-browser to attach to. `launch_argv` (the chrome-devtools-mcp fallback
    path) lazy-launches Chrome only on its first MCP tool call and never opens a
    standalone CDP port, so it stays reserved for driver="chrome-devtools"."""
    import subprocess
    if driver == "chrome-devtools":
        argv = B.launch_argv(apex, apex_dir, in_patterns, headless=False,
                             remote_debug_port=port)
    else:
        argv = B.chrome_launch_argv(apex, apex_dir, in_patterns, headless=False,
                                    remote_debug_port=port)
    subprocess.Popen(argv)


def write_copilot_snapshot(apex_dir, surface, cards, *, now_fn=None) -> Path:
    """Persist the dashboard-facing co-pilot snapshot (surface + advisory cards). NEVER
    includes cookies/tokens — the AuthContext is stored separately + gitignored."""
    ts = (now_fn or _now)()
    p = Path(apex_dir) / "copilot.json"
    p.write_text(json.dumps({"surface": surface, "cards": cards, "ts": ts}, indent=2),
                 encoding="utf-8")
    return p


def _now() -> str:  # pragma: no cover - trivial wall-clock
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(apex, apex_dir, in_patterns, *, in_scope_fn, origin_apex, provider=None,
        query_fn=None, port=9223, iterations=None, scope_gate=None,
        driver="agent-browser",
        goal="hunt the authenticated surface for IDOR/BAC/logic"):  # pragma: no cover - integration
    """The live co-pilot loop: attach to the operator's Chrome, then repeatedly either
    (a) DRIVE — when the control lock is held by the agent, run the bounded
    `drive_loop` and hand control back to the operator when it stops — or
    (b) OBSERVE (Slice 1) — read-only observe → suggest → write the snapshot.

    `driver` picks the BrowserBackend: "agent-browser" (default) attaches an
    AgentBrowserSession over --cdp to our already-spawned Chrome (see
    _default_spawn); "chrome-devtools" attaches chrome-devtools-mcp via
    B.attach_argv (the fallback path)."""
    if driver == "chrome-devtools":
        argv = B.attach_argv(port)
        with crawl_mod.LiveBrowser(argv) as live:
            backend = select_backend(driver, live)
            _copilot_loop(backend, apex_dir=apex_dir, in_scope_fn=in_scope_fn,
                         origin_apex=origin_apex, scope_gate=scope_gate,
                         provider=provider, query_fn=query_fn, goal=goal,
                         iterations=iterations)
        return
    from amaterasu.agent.agent_browser import AgentBrowserSession
    with AgentBrowserSession(port) as ab_session:
        backend = select_backend(driver, ab_session)
        _copilot_loop(backend, apex_dir=apex_dir, in_scope_fn=in_scope_fn,
                     origin_apex=origin_apex, scope_gate=scope_gate,
                     provider=provider, query_fn=query_fn, goal=goal,
                     iterations=iterations)


def _copilot_loop(backend, *, apex_dir, in_scope_fn, origin_apex, scope_gate,
                  provider, query_fn, goal, iterations):  # pragma: no cover - integration
    """The shared observe/drive loop body, factored out of run() so both the
    agent-browser and chrome-devtools driver paths share the same loop."""
    burp = burp_source_if_ready()          # None unless Burp is up + configured
    extra = [s for s in [burp] if s]
    i = 0
    while iterations is None or i < iterations:
        if ctl_mod.agent_holds(apex_dir):
            drive_loop(backend, apex_dir=apex_dir, in_scope_fn=in_scope_fn,
                       origin_apex=origin_apex, scope_gate=scope_gate,
                       provider=provider, goal=goal)
            ctl_mod.set_holder(apex_dir, "operator")   # hand back when the drive ends
        else:
            obs = observe_once(backend, in_scope_fn=in_scope_fn,
                               origin_apex=origin_apex, apex_dir=apex_dir,
                               extra_sources=extra)
            cards = suggest(obs["surface"], provider=provider, query_fn=query_fn)
            write_copilot_snapshot(apex_dir, obs["surface"], cards)
        i += 1


def main(argv=None):  # pragma: no cover - CLI wiring
    import argparse
    from amaterasu.agent.config import TARGETS_DIR
    from amaterasu.agent.scope_gate import ScopeGate
    from amaterasu.agent.orchestrator import _read_scope, _read_out_scope, resolve_apex_dir
    ap = argparse.ArgumentParser(prog="python3 -m amaterasu.agent.copilot")
    ap.add_argument("apex")
    ap.add_argument("--scope", required=True)
    ap.add_argument("--port", type=int, default=9223)
    ap.add_argument("--goal", default="hunt the authenticated surface for IDOR/BAC/logic")
    ap.add_argument("--browser-driver", choices=["agent-browser", "chrome-devtools"],
                    default="agent-browser",
                    help="browser driver (default agent-browser; chrome-devtools = fallback)")
    ap.add_argument("--browser-provider",
                    choices=["chrome-cdp", "kernel", "browserless", "browserbase"],
                    default="chrome-cdp",
                    help="cloud browser provider (default chrome-cdp; cloud bypasses the "
                         "egress mesh, gated)")
    args = ap.parse_args(argv)
    import os
    from amaterasu.agent.agent_browser import resolve_browser_provider
    # NOTE: cloud-launch is not wired yet (deferred follow-up) — even an
    # authorized cloud provider still runs through local chrome-cdp below.
    prov, banner = resolve_browser_provider(args.browser_provider, os.environ)
    if prov != "chrome-cdp":
        print(f"NOTE: cloud provider '{prov}' authorized, but cloud-launch is not yet "
              "wired — using local chrome-cdp (egress = VPNGate/Proton pool, unchanged). "
              "Cloud stealth providers are a follow-up.")
    elif banner:
        print(banner)
    apex_dir = Path(TARGETS_DIR) / resolve_apex_dir(args.apex)
    in_scope = _read_scope(args.scope)
    gate = ScopeGate(in_scope, _read_out_scope(args.scope))
    # Live bring-up: leak-gated spawn, then attach + loop. The operator logs in here.
    # NOTE (task-4 reconciliation): browser.py has no "read the ALREADY-ATTACHED
    # browser's exit IP through `port`" helper (no `_browser_exit_ip` / `_browser_ip`).
    # The only real leak-test primitives are `egress_leak_ok(browser_ip, host_ip)`,
    # `_host_ip()`, and `_default_browser_ip_fn(apex, apex_dir, in_patterns)` — the
    # same trio `browser.py`'s own `doctor` subcommand uses (it launches its OWN
    # headless proxied Chrome to sample the exit IP rather than reading the
    # operator's headful one on `port`). We reuse that exact real path here.
    from amaterasu.agent import browser as _B
    def _leak_check():
        browser_ip = _B._default_browser_ip_fn(args.apex, apex_dir, in_scope)
        return _B.egress_leak_ok(browser_ip, _B._host_ip())
    launch_operator_browser(args.apex, apex_dir, in_scope, port=args.port,
                            driver=args.browser_driver, leak_check_fn=_leak_check)
    run(args.apex, apex_dir, in_scope, in_scope_fn=gate.allows,
        origin_apex=args.apex, port=args.port, scope_gate=gate, goal=args.goal,
        driver=args.browser_driver)


if __name__ == "__main__":  # pragma: no cover
    main()


_ACTIONS = ("navigate", "click", "replay", "done")


def decide_action(snapshot, surface, goal, *, provider, model=None) -> dict:
    """One next-action judgment (the ONLY LLM step in the loop). Given the current
    DOM snapshot + observed surface + the operator's goal, the LLM returns a single
    structured action. Anything unparseable/invalid -> a fail-safe 'done' (stop)."""
    prompt = (
        "You are driving an operator's authenticated browser to hunt one goal. "
        "Return ONE next action as JSON, nothing else. Schema: "
        '{"action":"navigate|click|replay|done", "url":"<for navigate>", '
        '"uid":"<snapshot uid for click>", '
        '"instance":{"method","url","headers","body"}, "identity":"<session name for replay>", '
        '"mode":"burst|cross (replay_race only)", "why":"<one line>"}. '
        'Use "done" when the goal is met or you are stuck.\n\n'
        f"GOAL: {goal}\n\nDOM SNAPSHOT:\n{snapshot}\n\n"
        f"OBSERVED SURFACE (in-scope endpoints):\n{surface}\n")
    try:
        text = provider.complete(prompt, model=model or "", max_turns=1,
                                 timeout=120, tools_on=False)
        action = extract_json(text)
    except Exception:
        return {"action": "done", "why": "provider-error"}
    if not isinstance(action, dict) or action.get("action") not in _ACTIONS:
        return {"action": "done", "why": "unparseable"}
    return action


def gate_action(action, *, scope_gate) -> tuple:
    """Fail-closed scope gate for one action (SAFETY). navigate/replay must target an
    in-scope URL; click/evaluate/done pass here (a click's landed URL is unknowable
    pre-action -> audited post-action in the loop). Returns (ok, reason)."""
    kind = action.get("action")
    if kind == "navigate":
        url = str(action.get("url", "") or "")
        return (scope_gate.allows(url), "out-of-scope" if not scope_gate.allows(url) else "")
    if kind == "replay":
        url = str((action.get("instance") or {}).get("url", "") or "")
        return (scope_gate.allows(url), "out-of-scope" if not scope_gate.allows(url) else "")
    if kind == "evaluate":
        return (False, "evaluate-disabled")
    if kind in ("click", "done"):
        return (True, "")
    return (False, "unknown-action")


def execute_action(action, backend, *, apex_dir, scope_gate, send_fn=None) -> dict:
    """Execute ONE already-gated action via the BrowserBackend drive methods and/or
    the SP3 replay engine. Returns {action, ok, landed_url, result}. The AuthContext
    for a replay is loaded BY NAME (never inlined) and routes through the leak-guarded
    send_fn + the scope gate."""
    kind = action.get("action")
    if kind == "navigate":
        url = str(action.get("url", "") or "")
        backend.navigate(url)
        return {"action": kind, "ok": True, "landed_url": url, "result": None}
    if kind == "click":
        backend.click(str(action.get("uid", "") or ""))
        return {"action": kind, "ok": True, "landed_url": "", "result": None}
    if kind == "evaluate":
        res = backend.evaluate(str(action.get("script", "") or ""))
        return {"action": kind, "ok": True, "landed_url": "", "result": res}
    if kind == "replay":
        inst = action.get("instance") or {}
        identity = None
        name = action.get("identity")
        if name and name != "none":
            identity = session_mod.load(apex_dir, name)
        sf = send_fn or replay_mod.build_send_fn()
        mode = action.get("mode")
        landed = str(inst.get("url", "") or "")
        if mode in ("burst", "cross"):
            other = session_mod.load(apex_dir, action.get("other_identity")) \
                if action.get("other_identity") else None
            confirm = bool(action.get("confirm"))
            res = (replay_mod.cross_burst(inst, owner_identity=identity, other_identity=other,
                                          scope_gate=scope_gate, send_fn=sf, confirm=confirm)
                   if mode == "cross" else
                   replay_mod.burst(inst, identity=identity, scope_gate=scope_gate,
                                    send_fn=sf, confirm=confirm))
            statuses = (res or {}).get("statuses") or []
            ok = any(s != "refused" for s in statuses)
            return {"action": kind, "ok": ok, "landed_url": landed, "result": res}
        res = replay_mod.replay(inst, identity=identity, scope_gate=scope_gate,
                                send_fn=sf, confirm=bool(action.get("confirm")))
        return {"action": kind, "ok": not (res or {}).get("refused"),
                "landed_url": landed, "result": res}
    return {"action": "done", "ok": True, "landed_url": "", "result": None}


def drive_loop(backend, *, apex_dir, in_scope_fn, origin_apex, scope_gate, provider,
               goal, control_fn=None, now_fn=None, send_fn=None,
               max_steps=None, wallclock_s=None) -> dict:
    """The bounded, revocable autonomous drive (SP4 §6 Slice 2). Before EVERY action:
    (1) the control lock must still be held by the agent (operator revoke = immediate
    stop), (2) the step/wall-clock bound must not be exceeded. Each LLM-chosen action
    is scope-gated fail-closed before it runs; a landed URL that turns out out-of-scope
    stops the loop. Returns {steps, visited, stopped, log}. control_fn/now_fn/send_fn
    are injected seams (default: the control-lock file / monotonic clock / build_send_fn)."""
    import time
    holds = control_fn or (lambda: ctl_mod.agent_holds(apex_dir))
    clock = now_fn or time.monotonic
    steps_cap = COPILOT_MAX_STEPS if max_steps is None else max_steps
    time_cap = COPILOT_WALLCLOCK_S if wallclock_s is None else wallclock_s
    start = clock()
    visited: list = []
    log: list = []
    steps = 0
    while True:
        if not holds():
            return {"steps": steps, "visited": visited, "stopped": "revoked", "log": log}
        if steps >= steps_cap or (clock() - start) >= time_cap:
            return {"steps": steps, "visited": visited, "stopped": "bounded", "log": log}
        snap = backend.snapshot_dom()
        obs = observe_once(backend, in_scope_fn=in_scope_fn, origin_apex=origin_apex,
                           apex_dir=apex_dir)
        action = decide_action(snap, obs["surface"], goal, provider=provider)
        if action.get("action") == "done":
            log.append({"action": "done", "why": action.get("why", "")})
            return {"steps": steps, "visited": visited, "stopped": "done", "log": log}
        ok, reason = gate_action(action, scope_gate=scope_gate)
        if not ok:
            log.append({"action": action.get("action"), "refused": reason})
            return {"steps": steps, "visited": visited, "stopped": "scope-refused", "log": log}
        result = execute_action(action, backend, apex_dir=apex_dir, scope_gate=scope_gate,
                                send_fn=send_fn)
        steps += 1
        # The audit MUST key off the REAL current page, not `landed_url` — the
        # `click` branch of execute_action hardcodes landed_url="" (no pre-action
        # way to know a click's destination), so a click-driven out-of-scope nav
        # would otherwise never be caught. current_url() queries the actual page
        # after the action ran (click, navigate, or a same-request redirect).
        current = backend.current_url()
        landed = result.get("landed_url") or current
        if landed:
            visited.append(landed)
        log.append(result)
        page_changing = action.get("action") in ("navigate", "click")
        if page_changing and not current:
            # Fail-closed: a page-changing action left the current URL unparseable
            # (error page, download, about:blank, snapshot drift) -> we cannot
            # confirm the landing is in scope, so stop rather than keep driving.
            return {"steps": steps, "visited": visited, "stopped": "nav-audit-unknown",
                    "log": log}
        if current and not in_scope_fn(current):
            return {"steps": steps, "visited": visited, "stopped": "out-of-scope-nav",
                    "log": log}
    # unreachable


def burp_source_if_ready(*, burp_url=None, history_fn=None, detail_fn=None,
                         ready_fn=None) -> "object | None":
    """A BurpBackend TrafficSource when Burp is reachable+configured, else None (the
    co-pilot simply runs without the redundant channel). ready_fn defaults to
    preflight.burp_ready; history_fn/detail_fn default to the live Burp-MCP seam."""
    from amaterasu.agent.browser_backend import BurpBackend
    ready = ready_fn or (lambda: _burp_ready(burp_url))
    if not ready():
        return None
    if history_fn is None or detail_fn is None:
        try:
            history_fn, detail_fn = _burp_live_fns(burp_url)
        except NotImplementedError as exc:
            print(f"copilot: Burp reachable but live traffic wiring not implemented yet "
                  f"({exc}); running without the redundant channel. See the slice-3 "
                  f"deferred live smoke.")
            return None
    return BurpBackend(history_fn, detail_fn)


def _burp_ready(burp_url) -> bool:  # pragma: no cover - thin live wrapper
    import os
    from amaterasu.agent import preflight
    url = burp_url or os.environ.get("BURP_MCP_URL", "http://localhost:9876")
    return preflight.burp_ready(url)


def _burp_live_fns(burp_url):  # pragma: no cover - deferred live seam
    """The real Burp-MCP SSE history/detail readers, normalized to the co-pilot's
    {reqid,method,url,status} / {url,headers} shapes. DEFERRED live-wiring: connect to
    the Burp MCP SSE endpoint, call its proxy-history + request-detail tools, and map
    Burp's output format (unknown in this repo) into those shapes. Finalized in the
    Slice-3 live smoke, mirroring how SP1/SP2 wired their live browser seams."""
    raise NotImplementedError(
        "Burp live traffic seam — wire the Burp MCP SSE proxy-history reader here "
        "(deferred to the live smoke; see the slice-3 plan).")
