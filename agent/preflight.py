"""Preflight reachability check + Burp decision gate (never silently degrade)."""
from __future__ import annotations

import os
import socket
from urllib.parse import urlparse

_SETUP_HINT = ("Setup: in Burp, install the 'MCP Server' extension (BApp Store) "
               "and enable it; set BURP_MCP_URL / BURP_MCP_JAR. See "
               "amaterasu/agent/AGENT.md.")


class PreflightAbort(Exception):
    """Raised when the run must not proceed (Burp required/declined)."""


def probe_burp(url: str, timeout: float = 1.0) -> bool:
    """Cheap TCP reachability check on the Burp MCP endpoint."""
    u = urlparse(url if "://" in url else "http://" + url)
    host = u.hostname or "localhost"
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def burp_ready(url: str, *, probe=probe_burp) -> bool:
    """Burp MCP usable only if the SSE endpoint is reachable AND the bridge jar
    is configured (the `java -jar ${BURP_MCP_JAR}` server cannot start without it)."""
    return bool(os.environ.get("BURP_MCP_JAR")) and probe(url)


def preflight(*, burp_mode: str, burp_url: str, interactive: bool,
              probe=probe_burp, input_fn=input, log_fn=print) -> dict:
    """Decide whether to run with Burp. Returns {"burp": "on"|"off"} or aborts."""
    if burp_mode == "off":
        return {"burp": "off"}

    if burp_ready(burp_url, probe=probe):
        return {"burp": "on"}

    # Burp not reachable.
    if burp_mode == "require":
        raise PreflightAbort(f"Burp MCP required but not reachable at {burp_url}. {_SETUP_HINT}")

    # auto + down: warn, never silently continue.
    log_fn(f"WARNING: Burp MCP not reachable at {burp_url}. {_SETUP_HINT}")
    if interactive:
        try:
            ans = (input_fn("Continue without Burp? [y/N] ") or "").strip().lower()
        except EOFError:
            raise PreflightAbort("Aborted: Burp not available and no input to confirm.")
        if ans == "y":
            return {"burp": "off"}
        raise PreflightAbort("Aborted: Burp not available and user declined to continue.")
    raise PreflightAbort(
        "Burp MCP not reachable — pass --burp off to run without it, "
        "or --burp require to enforce it.")
