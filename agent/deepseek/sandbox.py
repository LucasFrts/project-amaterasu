"""Run the DeepSeek shell tool inside the arsenal docker container.

The shell tool executes model-authored commands; running them on the host is
unsafe (destructive commands, no isolation). The arsenal container (the same
Kali sandbox arsenal/runner.py uses) gives host-filesystem isolation. Scope of
NETWORK egress is still enforced separately by the host gate in tools.py."""
from __future__ import annotations

import subprocess

from amaterasu.arsenal.config import CONTAINER


def docker_shell_exec(timeout: int = 180):
    """Return a shell_exec(command: str) -> str that runs the command inside the
    arsenal container via `docker exec <CONTAINER> sh -c <command>`."""
    def _exec(command: str) -> str:
        full = ["docker", "exec", CONTAINER, "sh", "-c", command]
        try:
            p = subprocess.run(full, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=timeout)
        except subprocess.TimeoutExpired:
            return "ERROR: command timed out"
        return (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
    return _exec
