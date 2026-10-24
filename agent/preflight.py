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


def import_root_env_set() -> bool:
    """AMATERASU_IMPORT_ROOT present in this process's own environment.

    Shaped like `_jar_set()` above (Task 7 round 1, finding 5): an interactive
    Claude Code session spawns every python MCP server (rag/arsenal/replay/
    memory/capabilities/cve/hackerone) directly from the tracked `.mcp.json`
    at session start, before any amaterasu code runs -- so by the time this
    check (or any of our code) executes, that spawn has already succeeded or
    failed. This cannot preflight-block an interactive session; it exists for
    the paths that DO run this module (the autonomous CLI's own preflight)
    and so the warning text is discoverable/testable in one place rather than
    only living in a comment. The actual mitigation for the interactive path
    is documentation at the point of use -- see the Step 0 export
    prerequisite in plugin/assemble.py's `amaterasu-hunt` command body."""
    return bool(os.environ.get("AMATERASU_IMPORT_ROOT"))


def warn_if_import_root_unset(*, log_fn=print) -> None:
    """Print a loud, non-fatal warning when AMATERASU_IMPORT_ROOT is unset.

    Non-fatal because the autonomous CLI path that calls `preflight()` does
    not actually need the export itself (ClaudeCodeProvider roots its own
    child's env in `complete_ex`; McpBridge roots its own resolution env in
    `__init__` -- see agent/tests/test_mcp_registry_rooting.py). The var only
    matters for a *separately launched*, fully-interactive `claude` session
    (the `/amaterasu-hunt` plugin flow), which this module is never imported
    by. Still worth surfacing here: without it, nothing in the whole
    amaterasu tree ever points an operator at the gap before they are mid-run
    with every MCP tool CONNECTION_CLOSED and no failure obviously tied to
    this cause (the complies-but-silent gap finding 5 flagged)."""
    if import_root_env_set():
        return
    log_fn(
        "WARNING: AMATERASU_IMPORT_ROOT is not set in this process's "
        "environment. This run does not need it (the orchestrator roots its "
        "own child processes), but a SEPARATE interactive `claude` session "
        "using the /amaterasu-hunt plugin command DOES need it exported in "
        "the shell that launches `claude`, or every python MCP server "
        "(rag/arsenal/replay/memory/capabilities/cve/hackerone) will be "
        "CONNECTION_CLOSED with no further warning. "
        "export AMATERASU_IMPORT_ROOT=\"$(cd .. && pwd)\" before launching "
        "Claude Code from this checkout.")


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
    """Decide whether to run with Burp. Returns {"burp": "on"|"off"} or aborts."""
    warn_if_import_root_unset(log_fn=log_fn)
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
