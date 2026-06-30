"""Pure egress planner: given a tool card, its argv, and the selected --egress
mode, decide which container runs it and how its traffic is forced through the
tunnel. Default-deny — an unknown mode or a raw-SYN tool on the proxy tier is
refused, never run direct (the host has no VPN; a leak here exposes the real IP)."""
from __future__ import annotations

from dataclasses import dataclass, field

from amaterasu.arsenal.egress.config import (EGRESS_MODES, PROXY_URL,
                                             SCAN_CONTAINER)


class EgressError(RuntimeError):
    """Raised when no safe egress path exists for this tool+mode (fail-closed)."""


@dataclass
class EgressPlan:
    container: str
    argv: list[str]
    env: dict[str, str] = field(default_factory=dict)


def plan_egress(tool: dict, parts: list[str], mode: str, *,
                main_container: str) -> EgressPlan:
    if mode not in EGRESS_MODES:
        raise EgressError(f"unknown egress mode {mode!r} (default-deny)")
    raw_syn = bool(tool.get("raw_syn"))

    if mode == "off":
        return EgressPlan(main_container, list(parts), {})

    if mode == "direct":
        # Only amaterasu-arsenal-scan joins the Proton netns (compose
        # network_mode: container:amaterasu-proton-egress). Route ALL direct-tier
        # tools there so trusted traffic actually rides the tunnel — the main
        # arsenal container is firewalled to haproxy only and would leak/block.
        return EgressPlan(SCAN_CONTAINER, list(parts), {})

    # mode == "proxy"
    if raw_syn:
        raise EgressError(
            f"{tool.get('name')} sends raw SYN — cannot traverse the proxy pool; "
            "use --egress direct")
    if tool.get("ignores_proxy_env"):
        return EgressPlan(main_container, ["proxychains4", "-q", *parts], {})
    env = {"HTTP_PROXY": PROXY_URL, "HTTPS_PROXY": PROXY_URL, "ALL_PROXY": PROXY_URL}
    # Some Go tools (httpx) use a custom dialer that ignores the *_PROXY env vars and
    # need their native proxy flag instead — without it they connect direct and time
    # out (the container has no direct egress on the proxy tier). proxy_flag declares
    # that flag; env is still set, harmless for tools that do honor it.
    proxy_flag = tool.get("proxy_flag")
    if proxy_flag:
        return EgressPlan(main_container, [*parts, proxy_flag, PROXY_URL], env)
    return EgressPlan(main_container, list(parts), env)
