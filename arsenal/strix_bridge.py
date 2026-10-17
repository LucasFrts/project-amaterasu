"""The strix (SP-C) egress bridge — the fix for the confirmed real-IP leak
recorded in docs/superpowers/plans/2026-10-16-final-evolution.md Task 3.2 and
in project memory (project_strix_egress_ip_leak.md).

Why this exists: strix's sandbox drives its own Caido proxy internally, and
app-level HTTP_PROXY/HTTPS_PROXY env vars into that sandbox were confirmed
UNRELIABLE (one live attempt returned the real host IP, an identical repeat
minutes later returned a malformed response) — the same root cause already
fixed twice before for Burp and chrome-devtools-mcp: an app-level proxy
setting is not an enforced control.

The actual fix, live-verified repeatable (3/3 consistent VPNGate pool IPs,
zero leaks) on 2026-10-17:
1. An `--internal` docker network has NO route to the internet at all —
   this is enforced by the docker network driver itself, not by anything
   inside the sandbox container, so it holds even if every step below
   fails or is skipped. A bare bypass attempt from inside the sandbox on
   this network fails closed (DNS resolution / "Network is unreachable"),
   never an IP.
2. `amaterasu-haproxy` joins that same internal network (it already has a
   normal route out through the egress mesh on `docker_default` - this
   just gives the sandbox a path THROUGH haproxy without giving it a path
   around it).
3. The strix sandbox is told (`STRIX_DOCKER_SANDBOX_NETWORK`) to attach to
   that internal network instead of `docker_default`.
4. Once the sandbox container is up, Caido's own GraphQL API (a sidecar
   inside the sandbox, confirmed reachable at 127.0.0.1:48080) is told via
   `createUpstreamProxyHttp` to chain through `amaterasu-haproxy:8888` —
   this is a genuine, documented Caido capability (confirmed by live
   schema introspection), not something bolted on.

Known limitation, pre-existing in amaterasu's own egress mesh (not
introduced by this bridge): `amaterasu-haproxy` runs in `mode tcp` (a pure
TCP relay) and does not understand plain-HTTP forward-proxy semantics —
only HTTPS/CONNECT-tunneled traffic actually reaches a VPNGate pool IP
through it; a plain `http://` request gets a malformed response. This
mirrors how every other proxied arsenal tool already rides this same mesh.
"""
from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request

STRIX_INTERNAL_NETWORK = "strix-egress-internal"
HAPROXY_CONTAINER = "amaterasu-haproxy"
HAPROXY_PORT = 8888
CAIDO_PORT = 48080


class StrixBridgeError(RuntimeError):
    """Raised when the bridge cannot be established — never run strix
    without it; the caller should abort rather than fall back to a direct
    (leaking) path."""


def ensure_internal_network(*, network: str = STRIX_INTERNAL_NETWORK,
                            haproxy: str = HAPROXY_CONTAINER,
                            run_fn=None) -> None:
    """Idempotently create the `--internal` docker network and attach
    haproxy to it. Safe to call every run — `docker network create` on an
    existing name and `docker network connect` on an already-connected
    container both no-op (checked first, not relying on docker's own error
    swallowing, so a real failure still surfaces)."""
    run_fn = run_fn or _default_run
    existing = run_fn(["docker", "network", "ls", "--format", "{{.Name}}"])
    if network not in (existing.stdout or "").split():
        created = run_fn(["docker", "network", "create", "--internal", network])
        if created.returncode != 0:
            raise StrixBridgeError(f"could not create internal network {network!r}: "
                                   f"{created.stderr}")
    members = run_fn(["docker", "network", "inspect", network,
                      "--format", "{{range .Containers}}{{.Name}} {{end}}"])
    if haproxy not in (members.stdout or "").split():
        connected = run_fn(["docker", "network", "connect", network, haproxy])
        if connected.returncode != 0:
            raise StrixBridgeError(f"could not attach {haproxy!r} to {network!r}: "
                                   f"{connected.stderr}")


def wait_for_sandbox_container(*, known_containers: set[str], network: str = STRIX_INTERNAL_NETWORK,
                               timeout_s: float = 60.0, poll_s: float = 2.0,
                               run_fn=None) -> str:
    """Poll `docker ps` for the ONE new container that appears on `network`
    after strix is launched (every container already running before the
    call is in `known_containers`, so a slow-starting unrelated container
    on the same network is never mistaken for the sandbox).

    Raises StrixBridgeError on timeout — the caller must not proceed to
    configure Caido (or run strix) without a confirmed sandbox container,
    since that would mean either silently skipping the bridge or guessing."""
    run_fn = run_fn or _default_run
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        members = run_fn(["docker", "network", "inspect", network,
                          "--format", "{{range .Containers}}{{.Name}} {{end}}"])
        current = set((members.stdout or "").split())
        new = current - known_containers
        if new:
            if len(new) > 1:
                raise StrixBridgeError(
                    f"expected exactly one new container on {network!r}, got {new!r} — "
                    "refusing to guess which one is the strix sandbox")
            return next(iter(new))
        time.sleep(poll_s)
    raise StrixBridgeError(f"no new container appeared on {network!r} within {timeout_s}s")


def configure_caido_upstream(container: str, *, haproxy: str = HAPROXY_CONTAINER,
                             haproxy_port: int = HAPROXY_PORT,
                             caido_port: int = CAIDO_PORT, exec_fn=None) -> None:
    """Login as a Caido guest (same flow strix's own caido_bootstrap.py
    uses) and call createUpstreamProxyHttp to chain Caido's own egress
    through haproxy. Raises StrixBridgeError on any failure — the caller
    must treat an unconfigured Caido as "the sandbox cannot reach anything"
    (fails closed per the internal network, see module docstring), never
    as "fall through to a direct path"."""
    exec_fn = exec_fn or _default_docker_exec_python
    script = f"""
import urllib.request, json
def q(query, token=None):
    headers = {{'Content-Type': 'application/json'}}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request('http://127.0.0.1:{caido_port}/graphql',
                                 data=json.dumps({{'query': query}}).encode(),
                                 headers=headers, method='POST')
    return json.loads(urllib.request.urlopen(req, timeout=15).read())
r = q('mutation {{ loginAsGuest {{ token {{ accessToken }} }} }}')
tok = r['data']['loginAsGuest']['token']['accessToken']
create_q = '''
mutation {{
  createUpstreamProxyHttp(input: {{
    enabled: true,
    connection: {{ host: "{haproxy}", port: {haproxy_port}, isTLS: false }},
    allowlist: [],
    denylist: []
  }}) {{ proxy {{ id enabled }} }}
}}
'''
res = q(create_q, tok)
proxy = res.get('data', {{}}).get('createUpstreamProxyHttp', {{}}).get('proxy')
if not proxy or not proxy.get('enabled'):
    raise SystemExit('createUpstreamProxyHttp did not return an enabled proxy: ' + str(res))
print('OK')
"""
    result = exec_fn(container, script)
    if result.returncode != 0 or "OK" not in (result.stdout or ""):
        raise StrixBridgeError(
            f"Caido upstream-proxy configuration failed on {container!r}: "
            f"exit={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}")


def _default_run(argv: list[str]):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30)


def _default_docker_exec_python(container: str, script: str):
    return subprocess.run(["docker", "exec", container, "python3", "-c", script],
                          capture_output=True, text=True, timeout=30)


def known_network_members(network: str = STRIX_INTERNAL_NETWORK, *, run_fn=None) -> set[str]:
    """Snapshot of `network`'s current container names, for `wait_for_sandbox_container`'s
    `known_containers` — call this BEFORE launching strix."""
    run_fn = run_fn or _default_run
    result = run_fn(["docker", "network", "inspect", network,
                     "--format", "{{range .Containers}}{{.Name}} {{end}}"])
    return set((result.stdout or "").split())
