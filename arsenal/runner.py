"""Scope-safe tool runner: gate -> docker exec -> structured ToolResult."""
from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import os
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from amaterasu.arsenal.config import COMPOSE_FILE, CONTAINER, SCAN_CONTAINER, SCOPE_CHECKER
from amaterasu.arsenal.egress.wrapper import EgressError
from amaterasu.arsenal.registry import index_by_name, load_registry


@dataclass
class ToolResult:
    tool: str
    target: str | None
    command: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    output_files: list[str] = field(default_factory=list)
    scope_ok: bool = True
    ran: bool = False
    # Container-agent (strix) wall-clock outcome: timed_out = the run hit its
    # STRIX_RUN_TIMEOUT cap; graceful = it exited on SIGTERM (True) vs needed
    # SIGKILL (False); None when no timeout occurred or the engine has no cap.
    timed_out: bool = False
    graceful: bool | None = None


def build_command(tool: dict, target: str | None, extra_args=()) -> list[str]:
    # Split the template FIRST, then substitute {target} inside each token, so a
    # target carrying spaces/dashes (e.g. "https://x/ -rf") stays a single argv
    # element and cannot inject extra flags into the tool.
    parts = [
        tok.replace("{target}", target or "") if "{target}" in tok else tok
        for tok in shlex.split(tool["invoke"])
    ]
    return parts + list(extra_args or [])


def tool_binary(tool: dict) -> str:
    """The executable a tool actually runs — the first shlex token of its
    invoke template. Lets doctor check the real binary, not the registry name
    (e.g. httpx-fp -> httpx)."""
    return shlex.split(tool["invoke"])[0]


def resolve_egress(cli_value: str | None) -> str:
    """The effective egress tier for a runner invocation. An explicit --egress wins;
    otherwise inherit the run's tier from AMATERASU_EGRESS (set by the orchestrator);
    otherwise 'off' (standalone, back-compat)."""
    return cli_value if cli_value is not None else os.environ.get("AMATERASU_EGRESS", "off")


_INTERPRETERS = {"python", "python3", "python2", "ruby", "perl", "bash", "sh", "node"}


def doctor_check_cmd(tool: dict) -> list[str]:
    """In-container existence check for doctor: `which <binary>` for a plain
    executable, but `test -e <script>` when the invoke is interpreter-prefixed
    (`which python3` would always pass and mask a missing script, e.g. xsstrike)."""
    parts = shlex.split(tool["invoke"])
    if parts and parts[0] in _INTERPRETERS:
        for tok in parts[1:]:
            if "/" in tok:
                return ["test", "-e", tok]
    return ["which", tool_binary(tool)]


# --- default (live) dependencies; unit tests inject fakes instead ---

def _load_scope_checker_cls():
    spec = importlib.util.spec_from_file_location("cbb_scope_checker", SCOPE_CHECKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.ScopeChecker


def _read_scope_domains(scope_file) -> list[str]:
    p = Path(scope_file)
    if p.is_dir():
        p = p / "program.txt"
    if not p.exists():
        return []
    return [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


def _default_scope_check(target: str, scope_file) -> bool:
    domains = _read_scope_domains(scope_file)
    if not domains:
        return False                       # no scope -> deny (fail closed)
    checker = _load_scope_checker_cls()(domains)
    if checker.is_in_scope(target):
        return True
    # Loopback-IP <-> localhost equivalence (mirrors agent/scope_gate.py:ScopeGate.
    # allows so the orchestrator gate and this runner can never disagree on a
    # loopback target). The vendored cbb ScopeChecker cannot match a bare IP, so a
    # loopback target like http://127.0.0.1:3005/x was DENIED even when `localhost`
    # is in scope — which silently refused EVERY scope-gated tool run (incl. the
    # scanner_drive dalfox/xsstrike confirmer) against a self-hosted / loopback
    # target, leaving the scan to emit zero output. Loopback traffic never leaves
    # the host, so treat it as localhost: allow IFF localhost is itself in scope.
    # Fail-closed for every NON-loopback IP (no CIDR widening, no new hosts) and
    # when localhost is not in scope.
    if _is_loopback_target(target) and checker.is_in_scope("https://localhost"):
        return True
    return False


def scope_check_from_patterns(patterns: list[str]):
    """Build an ad-hoc 2-arg scope_check from explicit --allow patterns.

    Mirrors ``_default_scope_check``'s loopback-IP <-> localhost equivalence so
    this runner never disagrees with the orchestrator ScopeGate on a loopback
    target. The orchestrator builds the hunt/recon ``runner_fn`` with THIS
    check (``enum_check = scope_check_from_patterns(enum_allow)``), so without
    the equivalence a loopback target like ``http://127.0.0.1:3005/x`` was
    DENIED even when ``localhost`` is in scope -- silently refusing EVERY
    scope-gated tool (scanner_drive dalfox/xsstrike, active-recon
    ffuf/katana/nuclei) against a self-hosted / loopback target. The earlier
    fix only reached ``_default_scope_check``, which this path never uses.
    Fail-closed for every NON-loopback IP and when localhost is not in scope.
    """
    checker = _load_scope_checker_cls()([p.strip() for p in patterns if p.strip()])

    def _check(target, _scope_file=None):
        if checker.is_in_scope(target):
            return True
        if _is_loopback_target(target) and checker.is_in_scope("https://localhost"):
            return True
        return False

    return _check


HOST_EXEC = "__host__"   # sentinel: run the tool directly on the host, not docker exec
PROBE_TIMEOUT_S = 10     # per-canary cap: ~20 local probes => ~1-2min preflight


def _host_binary(binary: str) -> str:
    """Resolve a tool's executable for a HOST_EXEC run, preferring the Go toolchain
    bin dir over bare-PATH resolution.

    A loopback target under egress-off runs the tool directly on the host (not in
    the Kali container). A bare ``httpx`` then resolves through PATH, where
    ``~/.local/bin/httpx`` (an unrelated python httpx client) can shadow the
    projectdiscovery ``httpx`` installed in ``$GOPATH/bin`` — the shadow answers
    with empty/garbage output, so fingerprint sees ``bad_format: got ''`` and the
    whole fingerprint (and the cve/surface it feeds) is starved. Confirmed live on
    the Juice Shop + Elastic localhost runs.

    Returns an absolute path ONLY when the binary is found in a Go bin dir (or an
    ``AMATERASU_HOSTBIN_<TOOL>`` override is set); otherwise returns the name
    unchanged, preserving normal PATH resolution for scripts and non-go tools."""
    if "/" in binary:                       # already an explicit path — trust it
        return binary
    override = os.environ.get(
        "AMATERASU_HOSTBIN_" + binary.upper().replace("-", "_"))
    if override:
        return override
    dirs: list[str] = []
    if os.environ.get("GOBIN"):
        dirs.append(os.environ["GOBIN"])
    if os.environ.get("GOPATH"):
        dirs += [os.path.join(p, "bin")
                 for p in os.environ["GOPATH"].split(os.pathsep) if p]
    home = os.path.expanduser("~")
    dirs += [os.path.join(home, "go", "bin"), os.path.join(home, "gopath", "bin")]
    for d in dirs:
        cand = os.path.join(d, binary)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return binary


def _default_exec(parts: list[str], *, container: str = CONTAINER,
                  env: dict | None = None,
                  timeout: float | None = None) -> tuple[int, str, str]:
    import os
    if container == HOST_EXEC:
        # Host path: the tool runs directly, so it needs env vars in its own
        # process environment (docker's -e path is unavailable).
        full = list(parts)
        if full:
            full[0] = _host_binary(full[0])   # beat the ~/.local/bin PATH-shadow
        run_env = {**os.environ, **(env or {})}
    else:
        # Container path unchanged: env is injected via docker's -e flags; the
        # host-side `docker` CLI process keeps a plain environment.
        full = ["docker", "exec"]
        for k, v in (env or {}).items():
            full += ["-e", f"{k}={v}"]
        full += [container] + parts
        run_env = {**os.environ}
    try:
        p = subprocess.run(full, capture_output=True, text=True,
                           encoding="utf-8", errors="replace",
                           env=run_env, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else (
            exc.stdout.decode("utf-8", "replace") if exc.stdout else "")
        return 124, out, f"timeout after {timeout}s"
    return p.returncode, p.stdout, p.stderr


def exec_with_timeout(seconds: float):
    """Return an exec_fn that runs `docker exec [-e ENV] <container> ...` with a
    timeout. Container + env are supplied by the egress planner per call."""
    def _exec(parts: list[str], *, container: str = CONTAINER,
              env: dict | None = None,
              timeout: float | None = None) -> tuple[int, str, str]:
        import os
        eff = timeout if timeout is not None else seconds   # per-tool override wins
        if container == HOST_EXEC:
            # Host path: tool runs directly, needs env vars in its own process.
            full = list(parts)
            if full:
                full[0] = _host_binary(full[0])   # beat the ~/.local/bin PATH-shadow
            run_env = {**os.environ, **(env or {})}
        else:
            # Container path unchanged: env goes to the container via -e flags.
            full = ["docker", "exec"]
            for k, v in (env or {}).items():
                full += ["-e", f"{k}={v}"]
            full += [container] + parts
            run_env = {**os.environ}
        try:
            p = subprocess.run(full, capture_output=True, text=True,
                                encoding="utf-8", errors="replace",
                                env=run_env, timeout=eff)
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout if isinstance(exc.stdout, str) else (
                exc.stdout.decode("utf-8", "replace") if exc.stdout else "")
            return 124, out, f"timeout after {eff}s"
    return _exec


def _apply_auth(cmd: list, tool: dict, target: str | None, auth: dict | None) -> list:
    """Append the session's header args (Cookie + custom headers) to a tool's
    command when auth is set, the tool declares a header_flag, and the target is
    in the session's apex scope. Otherwise the command is unchanged."""
    if not auth or not target:
        return cmd
    hf = tool.get("header_flag")
    if not hf:
        return cmd
    from amaterasu.agent.session import auth_applies, header_args
    if not auth_applies(auth, target):
        return cmd
    extra: list = []
    for hval in header_args(auth):
        extra += [hf, hval]
    return cmd + extra


def _apply_roe_header(cmd: list, tool: dict) -> list:
    """Append the program's mandatory ROE header (`HackerOne: <handle>` from
    HACKERONE_HANDLE) to a tool's command when the tool declares a header_flag.
    No handle set, or no header_flag -> command unchanged."""
    hf = tool.get("header_flag")
    if not hf:
        return cmd
    from amaterasu.agent.roe import roe_header_args
    extra: list = []
    for hval in roe_header_args():
        extra += [hf, hval]
    return cmd + extra


def _is_loopback_target(target: str | None) -> bool:
    """True iff `target`'s host is loopback (localhost / *.localhost / 127.0.0.0/8
    / ::1). Loopback traffic never leaves the host, so --egress off cannot leak the
    real public IP for it. Fail-closed: unparseable/empty -> False."""
    if not target:
        return False
    host = urlparse(target if "://" in target else "https://" + target).hostname
    if not host:
        return False
    host = host.lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def run_tool(tool_name: str, target: str | None, extra_args=(), scope_file=None,
             confirm: bool = False, *, registry=None, scope_check=None,
             exec_fn=None, egress: str = "off", allow_bare: bool = False,
             auth: dict | None = None) -> ToolResult:
    from amaterasu.arsenal.egress.wrapper import EgressError, plan_egress
    tools = registry if registry is not None else load_registry()
    tool = index_by_name(tools)[tool_name]          # KeyError on unknown tool
    scope_check = scope_check or _default_scope_check
    exec_fn = exec_fn or _default_exec
    cmd = build_command(tool, target, extra_args)
    cmd = _apply_auth(cmd, tool, target, auth)
    cmd = _apply_roe_header(cmd, tool)
    cmd_str = " ".join(cmd)

    if tool.get("scope_required", True):
        # Fail closed: a scope_required tool needs an in-scope --target. A missing
        # target must NOT silently skip the gate (it could be smuggled via args).
        if not target or not scope_check(target, scope_file):
            return ToolResult(tool_name, target, cmd_str, 126,
                              stderr=f"OUT OF SCOPE or missing --target: {target}",
                              scope_ok=False, ran=False)

    if tool.get("requires_confirmation") and not confirm:
        return ToolResult(tool_name, target, cmd_str, 125,
                          stderr="requires --confirm (aggressive/exploit tool)",
                          scope_ok=True, ran=False)

    # --egress off egresses the BARE real IP (host has no VPN). Refuse against a
    # real target unless the operator explicitly accepts the leak.
    if egress == "off" and target and not allow_bare and not _is_loopback_target(target):
        return ToolResult(tool_name, target, cmd_str, 126,
                          stderr="--egress off would leak the BARE real IP; "
                                 "pass allow_bare/--i-know-this-leaks to override",
                          scope_ok=True, ran=False)

    try:
        plan = plan_egress(tool, cmd, egress, main_container=CONTAINER)
    except EgressError as exc:
        return ToolResult(tool_name, target, cmd_str, 126,
                          stderr=f"egress blocked (fail-closed): {exc}",
                          scope_ok=True, ran=False)

    container = plan.container
    if egress == "off" and _is_loopback_target(target):
        container = HOST_EXEC

    # Host -> container secret passthrough. A tool that needs a host credential
    # (API key read from the repo-root .env into os.environ) declares the env-var
    # NAMES in tools.yaml `host_env_passthrough:`; they ride the same `docker exec
    # -e` channel the egress tier already uses for *_PROXY. Generic on purpose --
    # no per-tool hardcoding here. A name unset on the host is silently skipped
    # (the tool is responsible for degrading gracefully without it).
    env = dict(plan.env)
    passthrough = tool.get("host_env_passthrough") or []
    if passthrough:
        # The orchestrator already load_env()s at startup, but the standalone
        # `arsenal.runner` CLI does not -- do it here so both entrypoints see
        # the repo-root .env. Never overrides an already-set var.
        from amaterasu.agent.config import load_env
        load_env()
        env.update({name: os.environ[name]
                    for name in passthrough if name in os.environ})

    start = time.monotonic()
    if tool.get("engine") == "container-agent":
        # strix (SP-C): the egress bridge is mandatory, not optional — a bare
        # subprocess.run here would be the exact app-level-proxy-only path
        # already confirmed to leak (project_strix_egress_ip_leak.md). See
        # arsenal/strix_bridge.py's module docstring for the full writeup.
        run_info: dict = {}
        exit_code, out, err = run_container_agent(plan.argv, env=env, info=run_info)
        return ToolResult(tool_name, target, cmd_str, exit_code, stdout=out, stderr=err,
                          duration_s=round(time.monotonic() - start, 3),
                          scope_ok=True, ran=True,
                          timed_out=bool(run_info.get("timed_out")),
                          graceful=run_info.get("graceful"))
    # Per-tool wall-clock cap: the tools.yaml `timeout:` when set (nuclei gets a longer
    # one), else ARSENAL_TOOL_DEFAULT_TIMEOUT_S. Previously a tool with no `timeout:`
    # ran with NO subprocess bound at all (sqlmap's 420s overrun).
    from amaterasu.agent.config import ARSENAL_TOOL_DEFAULT_TIMEOUT_S
    extra = {"timeout": tool.get("timeout") or ARSENAL_TOOL_DEFAULT_TIMEOUT_S}
    exit_code, out, err = exec_fn(plan.argv, container=container,
                                  env=env, **extra)
    return ToolResult(tool_name, target, cmd_str, exit_code, stdout=out, stderr=err,
                      duration_s=round(time.monotonic() - start, 3),
                      scope_ok=True, ran=True)


# Seconds a timed-out container agent gets to exit on SIGTERM before SIGKILL.
STRIX_KILL_GRACE_S = 10.0


def _communicate_bounded_info(proc, timeout_s: float,
                              grace_s: float = STRIX_KILL_GRACE_S
                              ) -> tuple[int, str, str, dict]:
    """Wait for a Popen with a wall-clock bound. On timeout: SIGTERM, a bounded
    grace window for a clean exit, then SIGKILL only if still alive. Always returns
    within timeout_s + grace_s. Exit code 124 on timeout. The info dict reports
    {"timed_out": bool, "graceful": bool|None} (graceful = exited on SIGTERM)."""
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.terminate()
        graceful = True
        try:
            proc.communicate(timeout=grace_s)
        except subprocess.TimeoutExpired:
            graceful = False
            proc.kill()
            try:
                proc.communicate(timeout=grace_s)
            except Exception:
                pass
        except Exception:
            pass
        how = "terminated (SIGTERM)" if graceful else "killed (SIGKILL after grace)"
        return 124, "", f"strix exceeded run timeout {timeout_s}s, {how}", {
            "timed_out": True, "graceful": graceful}
    return proc.returncode, out, err, {"timed_out": False, "graceful": None}


def _communicate_bounded(proc, timeout_s: float) -> tuple[int, str, str]:
    """Back-compat 3-tuple view of _communicate_bounded_info."""
    rc, out, err, _info = _communicate_bounded_info(proc, timeout_s)
    return rc, out, err


def run_container_agent(argv: list[str], *, env: dict | None = None,
                        bridge_timeout_s: float = 60.0,
                        run_timeout_s: float | None = None,
                        info: dict | None = None) -> tuple[int, str, str]:
    """Run a container-agent tool (strix) with the mandatory egress bridge:
    ensure the internal network, launch the tool, wait for its sandbox
    container, configure Caido's upstream proxy through haproxy, then wait
    for the tool to finish. Never falls through to a direct/unbridged run —
    any bridge-setup failure aborts BEFORE the tool's subprocess is even
    started, since the alternative is the confirmed leak path."""
    from amaterasu.arsenal.strix_bridge import (StrixBridgeError,
                                                configure_caido_upstream,
                                                ensure_internal_network,
                                                known_network_members,
                                                wait_for_sandbox_container,
                                                STRIX_INTERNAL_NETWORK)
    if run_timeout_s is None:
        from amaterasu.agent.config import STRIX_RUN_TIMEOUT
        run_timeout_s = STRIX_RUN_TIMEOUT
    ensure_internal_network()
    known = known_network_members()
    full_env = {**os.environ, **(env or {}),
               "STRIX_DOCKER_SANDBOX_NETWORK": STRIX_INTERNAL_NETWORK}
    proc = subprocess.Popen(argv, env=full_env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        sandbox = wait_for_sandbox_container(known_containers=known,
                                             timeout_s=bridge_timeout_s)
        configure_caido_upstream(sandbox)
    except StrixBridgeError as exc:
        proc.kill()
        proc.wait(timeout=10)
        return 1, "", f"strix egress bridge failed, aborted before any real traffic: {exc}"
    rc, out, err, timing = _communicate_bounded_info(proc, run_timeout_s)
    if info is not None:
        info.update(timing)
    return rc, out, err


# --- container lifecycle + CLI ---

def _container_running() -> bool:
    q = subprocess.run(["docker", "ps", "--filter", f"name={CONTAINER}",
                        "--format", "{{.Names}}"], capture_output=True, text=True)
    return CONTAINER in q.stdout.split()


def _scan_container_running() -> bool:
    """Read-only: is the --egress direct scan container up? (no side effects)."""
    q = subprocess.run(["docker", "ps", "--filter", f"name={SCAN_CONTAINER}",
                        "--format", "{{.Names}}"], capture_output=True, text=True)
    return SCAN_CONTAINER in q.stdout.split()


def services_for(mode: str) -> list[str]:
    """Compose services a given egress mode needs brought up."""
    if mode == "direct":
        return ["proton-egress", "amaterasu-arsenal-scan"]
    return ["amaterasu-arsenal"]


def require_proxy_ready(haproxy_up: bool) -> None:
    """Fail closed when --egress proxy is requested but the pool isn't up."""
    if not haproxy_up:
        raise EgressError("egress proxy pool is down — run "
                          "arsenal/docker/egress-up.sh first")


def _import_root() -> str:
    # runner.py = <import_root>/amaterasu/arsenal/runner.py
    root = Path(__file__).resolve().parents[2]
    assert (root / "amaterasu").is_dir(), f"import root not resolvable from {__file__}"
    return str(root)


def container_required(egress: str, target_base: str | None) -> bool:
    """Whether this run actually needs the Kali arsenal container up.

    False only for the one case run_tool already special-cases: a loopback target
    with egress off, where every tool is exec'd on the HOST (HOST_EXEC) because
    the container's own localhost is not the host's target. Demanding the
    container there blocks a run that never execs into it. Every other run —
    any real target, or any run still using an egress tier — needs it."""
    if egress != "off":
        return True
    return not _is_loopback_target(target_base)


def ensure_container(mode: str = "off") -> bool:
    """Bring up only the services `mode` needs (via the A3 compose) if down."""
    if mode != "direct" and _container_running():
        return True
    env = {**os.environ, "AMATERASU_DIR": _import_root()}
    subprocess.run(["docker", "compose", "-f", str(COMPOSE_FILE),
                    "up", "-d", *services_for(mode)],
                   capture_output=True, text=True, env=env)
    if mode == "direct":
        return _scan_container_running()
    return _container_running()


def agent_browser_status(version_fn=None) -> str:
    """One-line health string for agent-browser presence (arsenal doctor).
    agent-browser runs on the HOST (it is the browser driver), not in the Kali
    container — so this checks the host binary, not a docker exec."""
    def _default():
        import subprocess
        return subprocess.run(["agent-browser", "--version"],
                              capture_output=True, text=True, timeout=10).stdout.strip()
    version_fn = version_fn or _default
    try:
        v = version_fn()
        return f"agent-browser: present ({v})" if v else "agent-browser: MISSING (npm i -g agent-browser)"
    except Exception:
        return "agent-browser: MISSING (npm i -g agent-browser)"


def _probe_container(canary_net: str, net_class: str, egress: str) -> tuple[str, dict]:
    """(container, env) for one canary. Pure — no docker calls.

    local        -> main container, no proxy env: 127.0.0.1:9901 is the fixture
                    inside that same container, and loopback never leaves the host.
    tier+tcp-raw -> the Proton scan container: a SYN scan cannot traverse an HTTP
                    proxy, and the main container is firewalled to haproxy only.
    tier+3p-pass -> HOST_EXEC: the archive providers (wayback/commoncrawl/crt.sh)
                    refuse the rotating VPNGate pool, so this path egresses the
                    operator's REAL IP by explicit decision (see the spec's
                    accepted risk). Only gau and crt.sh ride it.
    tier+proxied -> whatever the run's tier already does for that tool.
    """
    from amaterasu.arsenal.egress.config import PROXY_URL
    if canary_net == "local":
        # The container bakes HTTP_PROXY/HTTPS_PROXY as always-on default env
        # (so every OTHER tool rides the proxy without extra wiring). A plain
        # `{}` here does NOT clear that — docker exec inherits the container's
        # default env regardless — so a proxy-aware client (nuclei, katana,
        # gowitness's headless Chrome) tries to route a 127.0.0.1 request
        # through haproxy -> the VPNGate relay, which can't reach back into
        # the container's own loopback, and hangs until the probe cap kills
        # it. Explicit empty values are the only way to actually unset them.
        return CONTAINER, {"HTTP_PROXY": "", "HTTPS_PROXY": "", "ALL_PROXY": "",
                           "http_proxy": "", "https_proxy": "", "all_proxy": ""}
    if net_class == "tcp-raw":
        return SCAN_CONTAINER, {}
    if net_class == "third-party-passive":
        return HOST_EXEC, {}
    if egress == "direct":
        return SCAN_CONTAINER, {}
    if egress == "proxy":
        return CONTAINER, {"HTTP_PROXY": PROXY_URL, "HTTPS_PROXY": PROXY_URL,
                           "ALL_PROXY": PROXY_URL}
    return CONTAINER, {}


def probe_tool(tool: dict, *, exec_fn=None, egress: str = "off") -> ToolResult:
    """Run one tool's canary. Never raises: an exec failure comes back as a
    ToolResult with exit 1 and the exception text in stderr, which
    probe_all turns into a probe_error verdict."""
    from amaterasu.arsenal.health import probe_plan
    plan = probe_plan(tool)
    if plan is None:
        raise ValueError(f"{tool.get('name')} declares no canary")
    argv, canary_net, net_class = plan
    container, env = _probe_container(canary_net, net_class, egress)
    exec_fn = exec_fn or _default_exec
    start = time.monotonic()
    if canary_net == "local":
        # Idempotent, best-effort: a dead fixture shows up as the probe's own
        # failure rather than being masked here.
        try:
            exec_fn(["start-canary"], container=container, env={}, timeout=5)
        except Exception:                    # noqa: BLE001
            pass
    # Per-canary override: PROBE_TIMEOUT_S fits a local-fixture round trip, but
    # a third-party-passive canary (subfinder/gau) hits REAL archive sources
    # (crt.sh, wayback) over HOST_EXEC and can legitimately take tens of
    # seconds; subfinder in particular buffers its whole result set and
    # flushes nothing until it exits, so killing it early always yields 0
    # bytes. Declaring a larger budget on just that canary is cheaper than
    # inflating the cap (and thus every run's preflight) for all ~20 tools.
    timeout_s = ((tool.get("health") or {}).get("canary") or {}).get(
        "timeout_s", PROBE_TIMEOUT_S)
    try:
        exit_code, out, err = exec_fn(argv, container=container, env=env,
                                      timeout=timeout_s)
    except Exception as exc:                      # noqa: BLE001 - probe must not crash
        return ToolResult(tool["name"], None, " ".join(argv), 1,
                          stderr=f"probe failed: {exc}",
                          duration_s=round(time.monotonic() - start, 3),
                          scope_ok=True, ran=False)
    return ToolResult(tool["name"], None, " ".join(argv), exit_code,
                      stdout=out, stderr=err,
                      duration_s=round(time.monotonic() - start, 3),
                      scope_ok=True, ran=True)


def probe_all(tools: list[dict], *, exec_fn=None, egress: str = "off"):
    """Probe every tool that declares a canary; tools without one are skipped
    (they are still covered by doctor()'s `which` sweep)."""
    from amaterasu.arsenal.health import HealthReport, Verdict, check_output, probe_plan
    verdicts = []
    for tool in tools or []:
        if probe_plan(tool) is None:
            continue
        res = probe_tool(tool, exec_fn=exec_fn, egress=egress)
        if not res.ran:
            verdicts.append(Verdict(tool["name"], False, "probe_error", res.stderr))
            continue
        verdicts.append(check_output(tool, res, contract="canary"))
    return HealthReport(tuple(verdicts))


def _doctor_lines(*, main_up: bool, scan_up: bool, missing: list, browser: str,
                  health_lines: list[str] | None = None) -> list[str]:
    """Pure report builder. `scan_up` is the --egress direct scan container; it is
    reported so a broken direct tier can't hide behind a healthy mode-off container.
    `health_lines` is HealthReport.lines() when --probe was requested — a tool can
    be present (`which` passes) and still incapable (nuclei without templates)."""
    lines = [f"container {CONTAINER}: {'UP' if main_up else 'DOWN'}"]
    if not main_up:
        lines.append("  -> build/run amaterasu-arsenal (see amaterasu/arsenal/docker/)")
        return lines
    lines.append(f"container {SCAN_CONTAINER} (--egress direct): {'UP' if scan_up else 'DOWN'}")
    if not scan_up:
        lines.append("  -> only needed for --egress direct; bring up via egress-up.sh "
                     "(needs a healthy proton-egress)")
    lines.append(f"registry tools missing in container: {missing or 'none'}")
    lines.append(browser)
    lines.extend(health_lines or [])
    return lines


def doctor(probe: bool = False) -> int:
    up = ensure_container("off")
    tools = load_registry()
    missing = []
    if up:
        for t in tools:
            if t.get("engine") in ("kali", "extra"):
                r = subprocess.run(["docker", "exec", CONTAINER, *doctor_check_cmd(t)],
                                   capture_output=True, text=True)
                if r.returncode != 0:
                    missing.append(t["name"])
    health_lines = None
    report_ok = True
    if probe and up:
        report = probe_all(tools, egress=resolve_egress(None))
        health_lines = report.lines()
        report_ok = report.ok
    for ln in _doctor_lines(main_up=up, scan_up=_scan_container_running(),
                            missing=missing, browser=agent_browser_status(),
                            health_lines=health_lines):
        print(ln)
    return 0 if (up and report_ok) else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="amaterasu.arsenal.runner")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    dr = sub.add_parser("doctor")
    dr.add_argument("--probe", action="store_true",
                    help="run each tool's canary (capability check) instead of only "
                         "`which` — catches a present-but-incapable tool, e.g. nuclei "
                         "with no templates or gau blocked by its providers")
    pr = sub.add_parser("run")
    pr.add_argument("tool")
    pr.add_argument("--target", default=None)
    pr.add_argument("--scope", default=None, help="program dir / file with scope patterns")
    pr.add_argument("--allow", default=None, help="ad-hoc comma-separated scope patterns")
    pr.add_argument("--confirm", action="store_true")
    pr.add_argument("--egress", choices=["proxy", "direct", "off"], default=None,
                    help="egress tier: proxy=VPNGate rotation (recon), "
                         "direct=ProtonVPN (PoC/cred), off=BARE real IP (debug). "
                         "Unset = inherit AMATERASU_EGRESS (the run's tier), else off.")
    pr.add_argument("--i-know-this-leaks", action="store_true", dest="allow_bare",
                    help="allow --egress off against a real target (leaks real IP)")
    pr.add_argument("args", nargs="*")
    a = p.parse_args(argv)

    if a.command == "list":
        for t in load_registry():
            print(f"{t['name']:22} {t.get('safety',''):8} {t.get('category','')}")
        return 0
    if a.command == "doctor":
        return doctor(probe=getattr(a, "probe", False))
    if a.command == "run":
        a.egress = resolve_egress(a.egress)
        sc = scope_check_from_patterns(a.allow.split(",")) if a.allow else None
        if a.egress == "proxy":
            hap = subprocess.run(["docker", "ps", "--filter", "name=amaterasu-haproxy",
                                  "--format", "{{.Names}}"], capture_output=True, text=True)
            try:
                require_proxy_ready("amaterasu-haproxy" in hap.stdout.split())
            except EgressError as exc:
                print(str(exc)); return 1
        if not ensure_container(a.egress):
            print(f"container for --egress {a.egress} not available — see amaterasu/arsenal/docker/")
            return 1
        res = run_tool(a.tool, a.target, a.args, scope_file=a.scope,
                       confirm=a.confirm, scope_check=sc,
                       egress=a.egress, allow_bare=a.allow_bare)
        print(f"[{res.exit_code}] ran={res.ran} scope_ok={res.scope_ok}  {res.command}")
        if res.stdout:
            print(res.stdout)
        if res.stderr:
            print(res.stderr)
        return res.exit_code
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
