"""Preflight reachability check + Burp decision gate (never silently degrade)."""
from __future__ import annotations

import os
import socket
from urllib.parse import urlparse

_SETUP_HINT = ("Setup: in Burp, install the 'MCP Server' extension (BApp Store) "
               "and enable it; set BURP_MCP_URL / BURP_MCP_PROXY_JAR. See "
               "amaterasu/agent/AGENT.md.")


def _jar_set() -> bool:
    """Burp bridge jar configured. The MCP registry + .env use BURP_MCP_PROXY_JAR;
    accept the legacy BURP_MCP_JAR name as a fallback."""
    return bool(os.environ.get("BURP_MCP_PROXY_JAR") or os.environ.get("BURP_MCP_JAR"))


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
    is configured (the `java -jar ${BURP_MCP_PROXY_JAR}` server cannot start without it)."""
    return _jar_set() and probe(url)


def burp_status(jar_set: bool, endpoint_up: bool) -> str:
    """Why Burp MCP is/ isn't usable: 'ok' | 'no_jar' | 'unreachable'."""
    if not jar_set:
        return "no_jar"
    if not endpoint_up:
        return "unreachable"
    return "ok"


def preflight(*, burp_mode: str, burp_url: str, interactive: bool,
              probe=probe_burp, input_fn=input, log_fn=print) -> dict:
    """Decide whether to run with Burp. Returns {"burp": "on"|"off"} or aborts.

    Does not warn about AMATERASU_IMPORT_ROOT: this is the autonomous CLI's
    own preflight, called on every `--mock` run, every eval run and every
    `--burp off` run, and that var does not matter on this path at all
    (ClaudeCodeProvider/McpBridge root their own env -- see
    agent/tests/test_mcp_registry_rooting.py). The interactive mitigation
    lives at the point of use instead: the `/amaterasu-hunt` Step 0
    prerequisite text in `plugin/assemble.py`, which is the path that
    actually needs the export."""
    if burp_mode == "off":
        return {"burp": "off"}

    status = burp_status(_jar_set(), probe(burp_url))
    if status == "ok":
        return {"burp": "on"}

    cause = ("Burp MCP jar not configured: set BURP_MCP_PROXY_JAR (the "
             "`java -jar ${BURP_MCP_PROXY_JAR}` bridge cannot start without it)."
             if status == "no_jar"
             else f"Burp MCP endpoint unreachable at {burp_url}.")

    if burp_mode == "require":
        raise PreflightAbort(f"Burp MCP required but unavailable. {cause} {_SETUP_HINT}")

    # auto + down: warn, never silently continue.
    log_fn(f"WARNING: Burp MCP unavailable. {cause} {_SETUP_HINT}")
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
