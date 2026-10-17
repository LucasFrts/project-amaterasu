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
    # A container-agent tool (strix, SP-C) manages its OWN docker sandbox as a
    # host-side CLI process — docker-exec'ing it INSIDE the Kali arsenal
    # container would be a category error (no `strix` binary there, no
    # docker-in-docker). This is about where amaterasu's own subprocess call
    # for the tool lands, independent of --egress mode; the sandbox's OWN
    # egress is a separate, still-open concern (see arsenal/tools.yaml).
    if tool.get("engine") == "container-agent":
        from amaterasu.arsenal.runner import HOST_EXEC
        return EgressPlan(HOST_EXEC, list(parts), {})
    raw_syn = bool(tool.get("raw_syn"))
    # The tool's declared network class (arsenal/tools.yaml `health.net_class`).
    # Absent = "proxied", the historical behavior.
    net_class = ((tool.get("health") or {}).get("net_class")) or "proxied"

    if mode == "off":
        return EgressPlan(main_container, list(parts), {})

    if mode == "direct":
        # Only amaterasu-arsenal-scan joins the Proton netns (compose
        # network_mode: container:amaterasu-proton-egress). Route ALL direct-tier
        # tools there so trusted traffic actually rides the tunnel — the main
        # arsenal container is firewalled to haproxy only and would leak/block.
        return EgressPlan(SCAN_CONTAINER, list(parts), {})

    # mode == "proxy"
    if net_class == "tcp-raw":
        # A SYN scan cannot traverse an HTTP proxy, and the main container has
        # neither DNS nor direct egress — that combination is why naabu failed
        # with "no valid ipv4 or ipv6 targets" on every attempt. Route it to the
        # Proton tier (still tunnelled, never the real IP) instead of refusing:
        # a refusal means no port scan at all, which is the status quo we are
        # fixing.
        return EgressPlan(SCAN_CONTAINER, list(parts), {})

    if net_class == "third-party-passive":
        # Archive/CT sources (wayback, commoncrawl, otx, crt.sh) refuse the
        # rotating VPNGate pool, so these tools returned zero bytes for the whole
        # run. They query THIRD PARTIES, never the target. Operator decision:
        # run them on the host, i.e. the real IP. Documented accepted risk —
        # the query carries the target domain, so a third party can associate
        # this IP with research on that target.
        from amaterasu.arsenal.runner import HOST_EXEC
        return EgressPlan(HOST_EXEC, list(parts), {})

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
