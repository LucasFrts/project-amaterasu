"""Preflight reachability check + Burp decision gate (never silently degrade)."""
from __future__ import annotations

import os
import socket
from pathlib import Path
from urllib.parse import urlparse

from amaterasu.agent.mcp.rooting import import_root

_SETUP_HINT = ("Setup: in Burp, install the 'MCP Server' extension (BApp Store) "
               "and enable it; set BURP_MCP_URL / BURP_MCP_PROXY_JAR. See "
               "amaterasu/agent/AGENT.md.")


def _jar_set() -> bool:
    """Burp bridge jar configured. The MCP registry + .env use BURP_MCP_PROXY_JAR;
    accept the legacy BURP_MCP_JAR name as a fallback."""
    return bool(os.environ.get("BURP_MCP_PROXY_JAR") or os.environ.get("BURP_MCP_JAR"))


def import_root_env_set() -> bool:
    """AMATERASU_IMPORT_ROOT present (non-empty) in this process's own
    environment. Presence only -- does NOT mean the value is correct. See
    `import_root_env_status()` for the value-aware check; presence alone is
    not a safe signal to skip a warning on (round 2 review findings 3/4/6:
    a wrong-but-set value is worse than an unset one, and this predicate
    alone cannot tell them apart)."""
    return bool(os.environ.get("AMATERASU_IMPORT_ROOT"))


def import_root_env_status() -> str:
    """'unset' | 'correct' | 'wrong' for AMATERASU_IMPORT_ROOT in this
    process's own environment.

    'correct' requires more than presence: the value must actually be a
    directory containing the amaterasu package (checked via the same
    `<value>/amaterasu/agent/mcp/rooting.py` marker file Task 7 round 2
    review finding 3 asked for), and it is compared against
    `import_root()` -- the single canonical, already-tested derivation --
    rather than trusted at face value. A wrong-but-set value (stale export,
    one checkout's root pasted into another's shell profile, a typo) is the
    dangerous case: every python MCP server dies with ModuleNotFoundError /
    CONNECTION_CLOSED exactly as if the var were unset, but a presence-only
    check stays silent (round 2 findings 2/3/4/6, all proven live)."""
    value = os.environ.get("AMATERASU_IMPORT_ROOT")
    if not value:
        return "unset"
    try:
        marker = Path(value) / "amaterasu" / "agent" / "mcp" / "rooting.py"
        value_ok = marker.is_file()
    except OSError:
        value_ok = False
    if value_ok and value == str(import_root()):
        return "correct"
    return "wrong"


def warn_if_import_root_unset(*, log_fn=print) -> None:
    """Print a loud, non-fatal warning when AMATERASU_IMPORT_ROOT is unset OR
    set to the wrong value.

    Non-fatal because the autonomous CLI path does not actually need the
    export itself (ClaudeCodeProvider roots its own child's env in
    `complete_ex`; McpBridge roots its own resolution env in `__init__` --
    see agent/tests/test_mcp_registry_rooting.py). The var only matters for
    a *separately launched*, fully-interactive `claude` session (the
    `/amaterasu-hunt` plugin flow), which this module is never imported by.
    This function is kept as a directly-callable, directly-tested check
    (round 2 review finding 5: `preflight()` itself no longer calls it
    unconditionally -- see that function's docstring for why firing it on
    every autonomous run was noise, not signal)."""
    status = import_root_env_status()
    if status == "correct":
        return
    correct_root = str(import_root())
    if status == "unset":
        log_fn(
            "WARNING: AMATERASU_IMPORT_ROOT is not set in this process's "
            "environment. This run does not need it (the orchestrator roots its "
            "own child processes), but a SEPARATE interactive `claude` session "
            "using the /amaterasu-hunt plugin command DOES need it exported in "
            "the shell that launches `claude`, or every python MCP server "
            "(rag/arsenal/replay/memory/capabilities/cve/hackerone) will be "
            "CONNECTION_CLOSED with no further warning. "
            f'export AMATERASU_IMPORT_ROOT="{correct_root}" before launching '
            "Claude Code from this checkout.")
    else:
        value = os.environ.get("AMATERASU_IMPORT_ROOT")
        log_fn(
            f"WARNING: AMATERASU_IMPORT_ROOT is set to {value!r}, but that is "
            f"NOT the amaterasu import root -- expected {correct_root!r}. A "
            "wrong-but-set value is worse than an unset one: every python MCP "
            "server (rag/arsenal/replay/memory/capabilities/cve/hackerone) "
            "spawned by a SEPARATE interactive `claude` session using the "
            "/amaterasu-hunt plugin command will be CONNECTION_CLOSED with "
            "ModuleNotFoundError, with no further warning. Fix the export: "
            f'export AMATERASU_IMPORT_ROOT="{correct_root}" before launching '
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
    """Decide whether to run with Burp. Returns {"burp": "on"|"off"} or aborts.

    Does NOT call `warn_if_import_root_unset()` (round 2 review finding 5):
    this is the autonomous CLI's own preflight, called on every `--mock` run,
    every eval run and every `--burp off` run, and AMATERASU_IMPORT_ROOT does
    not matter on this path at all (see that function's docstring) -- so the
    warning fired as unconditional, 100%-of-runs noise sitting two lines
    above the one warning that does cost the hunt evidence (`Burp MCP
    unavailable`, directly below). The interactive mitigation lives at the
    point of use instead: the `/amaterasu-hunt` Step 0 prerequisite text in
    `plugin/assemble.py`, which is the path that actually needs the export."""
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
