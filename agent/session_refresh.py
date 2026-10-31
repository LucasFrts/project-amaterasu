"""Session auto-refresh preflight (authed-session automation §3).

Runs once at orchestrator session_start. A live session is a no-op. A stale cookie
(the common Cloudflare rotation case) is self-healed by one headless warm-profile
navigation on the same persistent profile and fixed egress, then re-probed. If the
probe still fails, the token is treated as dead: the operator takes the pause-gate
and a critical human_needed event is emitted. Never a false "all good" -- a session
that fails after the refresh is never reported live."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Callable

from amaterasu.agent import copilot_control, login_config
from amaterasu.agent import session as session_mod

_REFRESH_PORT = 9445  # distinct from the operator login Chrome's default 9333
_WS_WAIT_S = 20.0


def _headless_refresh_enabled() -> bool:
    """Shared gate for the headless self-heal. AMATERASU_SESSION_REFRESH_HEADLESS=0
    skips it outright (for a Cloudflare-walled target a headless navigation cannot
    render the page, so the self-heal is wasted). Default '1' keeps today's behavior
    for every target."""
    return os.environ.get("AMATERASU_SESSION_REFRESH_HEADLESS", "1") != "0"


def resolve_probe_url(apex_dir: Path | None, ctx: dict) -> str:
    """Where the liveness probe reads: ctx probe_url, then login.json probe_url,
    then the apex origin. (login_url is a login form, so it is never a probe target.)"""
    if ctx.get("probe_url"):
        return str(ctx["probe_url"]).strip()
    if apex_dir is not None:
        cfg = login_config.load(Path(apex_dir)) or {}
        if cfg.get("probe_url"):
            return cfg["probe_url"]
    return session_mod.probe_url(ctx)


def refresh_target(apex_dir: Path, ctx: dict, explicit: str | None = None) -> str:
    """Where the headless refresh navigates: explicit arg, then login.json probe_url,
    then ctx probe_url, then login.json login_url, then the apex origin."""
    cfg = login_config.load(Path(apex_dir)) or {}
    for cand in (explicit, cfg.get("probe_url"), ctx.get("probe_url"), cfg.get("login_url")):
        if cand and str(cand).strip():
            return str(cand).strip()
    return session_mod.probe_url(ctx)


def ensure_fresh(apex_dir: Path, ctx: dict, *, probe_fn, refresh_fn, elog=None) -> str:
    """Returns 'live', 'refreshed', or 'human_needed'.

    refresh_fn(ctx) may return the refreshed AuthContext dict; the re-probe then uses
    that dict (the in-memory ctx would still carry the stale cookies). Returning
    None keeps the original ctx for the re-probe.

    When AMATERASU_SESSION_REFRESH_HEADLESS=0 the headless self-heal is skipped outright
    (refresh_fn returns ctx unchanged, not attempted-then-failed). The human_needed event
    then carries reason "cf_headless_refresh_disabled" instead of "token_dead", so
    events.jsonl distinguishes "never tried" from "tried and failed"."""
    if probe_fn(ctx):
        return "live"
    refreshed = refresh_fn(ctx)
    probe_ctx = refreshed if isinstance(refreshed, dict) else ctx
    if probe_fn(probe_ctx):
        if elog is not None:
            elog.emit("session_refreshed", phase="session_refresh",
                      detail={"reason": "stale_cookie"})
        return "refreshed"
    copilot_control.set_holder(apex_dir, "operator")
    reason = "token_dead" if _headless_refresh_enabled() else "cf_headless_refresh_disabled"
    if elog is not None:
        # NOTE: do NOT add host=/agent_id= here -- "session_refresh" is not in
        # config.PHASES, and aggregate._touch would store it on the host
        # entity, making liveness.compute_status raise KeyError (see the
        # LANDMINE comment in tui/aggregate.py::_touch).
        from amaterasu.agent.telemetry import human_needed_detail
        elog.emit("human_needed", phase="session_refresh",
                  detail=human_needed_detail(
                      reason,
                      action="run: browser.py up <apex> --login, resolve "
                             "CAPTCHA/2FA, then capture"))
    return "human_needed"


def build_probe_fn(runner_fn=None, *, apex_dir: Path | None = None) -> Callable[[dict], bool]:
    """probe(ctx) -> bool through session.session_probe with the egress-proxied runner."""
    runner = runner_fn or session_mod._default_runner()

    def probe(ctx: dict) -> bool:
        return session_mod.session_probe(
            {**ctx, "probe_url": resolve_probe_url(apex_dir, ctx)}, runner)
    return probe


def _headless_fetch_cookies(url: str, apex: str, apex_dir: Path) -> list:  # pragma: no cover - real Chrome
    """Launch the warm profile headless, navigate to `url`, return raw CDP cookies."""
    from amaterasu.agent import browser
    from amaterasu.agent.browser import _default_resolve_ws
    pats = browser._scope_patterns(apex_dir, apex)
    argv = browser.chrome_launch_argv(apex, apex_dir, pats, headless=True,
                                      remote_debug_port=_REFRESH_PORT)
    proc = subprocess.Popen(argv, start_new_session=True)
    try:
        deadline = time.monotonic() + _WS_WAIT_S
        while True:
            try:
                _default_resolve_ws(_REFRESH_PORT)
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise RuntimeError("headless refresh Chrome did not open its CDP port")
                time.sleep(0.5)
        browser.cdp_navigate(_REFRESH_PORT, url)
        return browser.cdp_get_cookies(_REFRESH_PORT)
    finally:
        browser.cdp_close_page(_REFRESH_PORT)
        proc.terminate()


def build_refresh_fn(apex: str, apex_dir: Path, *, navigate_fn=None,
                     probe_url: str | None = None) -> Callable[[dict], dict]:
    """refresh(ctx) -> refreshed ctx. Navigates to refresh_target(...), merges the
    fresh in-scope cookies over the old ones, and rewrites sessions/<name>.json.
    navigate_fn(url, apex, apex_dir) -> raw CDP cookie list (injectable for tests)."""
    from amaterasu.agent import browser
    nav = navigate_fn or _headless_fetch_cookies

    def refresh(ctx: dict) -> dict:
        if not _headless_refresh_enabled():
            return ctx  # skipped outright; ensure_fresh's re-probe fails -> human_needed
        target = refresh_target(Path(apex_dir), ctx, explicit=probe_url)
        raw = nav(target, apex, Path(apex_dir))
        fresh = browser._cookies_from_cdp(raw or [], apex)
        new_ctx = {**ctx, "cookies": {**(ctx.get("cookies") or {}), **fresh}}
        session_mod.save(Path(apex_dir), new_ctx)
        return new_ctx
    return refresh
