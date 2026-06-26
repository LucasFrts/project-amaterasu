# Rotating Egress Layer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move all VPN egress off the host into a containerized, killswitched, rotating egress layer (gluetun + HAProxy) with a fail-closed `--egress` selector, so a tunnel drop never kills the run or leaks the operator's real IP.

**Architecture:** A pool of `gluetun` containers (one VPNGate OpenVPN relay each, `FIREWALL=on`) sit behind an `haproxy` round-robin that auto-ejects dead relays. The main `arsenal` container drops `network_mode: host`, routes through HAProxy via proxy env + a default-deny egress firewall, and selects a tier with `--egress {proxy|direct|off}`. A separate `proton-egress` gluetun container (ProtonVPN creds from `.env`) serves the trusted `direct` tier and the forward-looking raw-SYN scan netns. Python pieces — VPNGate config fetcher, HAProxy config generator, runner egress wrapper, connectivity/leak healthcheck — are pure/injectable and unit-tested offline; the Docker infra is validated by `docker compose config` plus a documented manual leak test.

**Tech Stack:** Python 3, gluetun (qmcgaw/gluetun), HAProxy, Docker Compose, proxychains-ng, pytest.

## Global Constraints

- Run all `python3 -m amaterasu.…` commands and `pytest` from the **parent** directory of this repo (the repo IS the `amaterasu` package). `conftest.py` at the repo root roots imports for pytest run from inside the repo — both `cd amaterasu && python3 -m pytest arsenal/tests` and `python3 -m pytest amaterasu/arsenal/tests` from the parent work.
- **Host runs NO VPN.** The egress layer is the only thing between a tool and the operator's bare real IP. Every leak path must be sealed by construction (fail-closed), never by hoping a tool honors `HTTP_PROXY`.
- **Fail-closed everywhere:** unknown/unmapped egress → blocked, not direct. A failed `proxy`/`direct` tunnel → honest fail state, never a silent fallback to `off`.
- **`--egress off` = bare real IP.** Debug-only; must refuse to run against an in-scope target without an explicit confirm flag.
- **Trust boundary:** VPNGate relays are untrusted (volunteer exit nodes) — recon only. PoC/credential traffic uses `direct` (ProtonVPN).
- Deterministic code wherever possible; keep every external dependency injectable so tests stay offline (follow `arsenal/tests/test_runner.py` and `agent/tests/test_orchestrator.py` conventions — fakes, `tmp_path`, no real subprocess/network).
- Do NOT change the scope gate, ROE prompt prefix, or post-PoC scope audit.
- Secrets live in the gitignored `.env` (same pattern as `DEEPSEEK_API_KEY`); never commit a key.
- Spec: `docs/superpowers/specs/2026-06-26-rotating-egress-layer-design.md`.

## File Structure

New cohesive `arsenal/egress/` package (egress concern lives together):

| File | Responsibility |
|---|---|
| `arsenal/egress/__init__.py` | package marker |
| `arsenal/egress/config.py` | egress constants: modes, pool size, country allowlist, ports, proxy URL, scan container name, VPNGate CSV URL |
| `arsenal/egress/vpngate.py` | fetch + parse + filter the VPNGate CSV → write N `.ovpn` configs (pure parser injectable) |
| `arsenal/egress/haproxy.py` | render `haproxy.cfg` text from a list of backends |
| `arsenal/egress/wrapper.py` | pure fn: `(tool, target, parts, mode)` → `EgressPlan(container, argv, env)`; default-deny |
| `agent/vpn_check.py` | `check_connectivity(endpoint)` + `egress_public_ip()` + `assert_not_real_ip()` |

Modified:

| File | Change |
|---|---|
| `arsenal/runner.py` | `run_tool(..., egress=...)`; `--egress` CLI flag; pre-run egress assertion hook |
| `arsenal/config.py` | add `SCAN_CONTAINER`, `EGRESS_DIR` paths |
| `arsenal/docker/docker-compose.yml` | drop `network_mode: host`; add `egress-1..N`, `proton-egress`, `haproxy`, `arsenal-scan`; arsenal proxy env + default-deny firewall |
| `arsenal/docker/arsenal-firewall.sh` | **new** entrypoint: default-DROP egress except HAProxy |
| `agent/orchestrator.py` | connectivity gate before fingerprint dispatch + honest `fingerprint_failed` on egress loss |
| `.env.example` | ProtonVPN keys + egress docs |
| `arsenal/tools.yaml` (schema doc only) | document optional `raw_syn: true` card flag (none set today) |

---

### Task 1: Egress config constants

**Files:**
- Create: `arsenal/egress/__init__.py` (empty)
- Create: `arsenal/egress/config.py`
- Test: `arsenal/tests/test_egress_config.py`

**Interfaces:**
- Produces: `EGRESS_MODES = ("proxy", "direct", "off")`, `POOL_SIZE: int`, `COUNTRY_ALLOWLIST: tuple[str,...]`, `HAPROXY_HOST="haproxy"`, `HAPROXY_PORT=8888`, `PROXY_URL="http://haproxy:8888"`, `SCAN_CONTAINER="amaterasu-arsenal-scan"`, `VPNGATE_CSV_URL`, `EGRESS_DIR` (Path). Consumed by Tasks 2–8.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_egress_config.py`:

```python
from amaterasu.arsenal.egress import config


def test_egress_modes_are_the_three_tiers():
    assert config.EGRESS_MODES == ("proxy", "direct", "off")


def test_proxy_url_points_at_haproxy_endpoint():
    assert config.PROXY_URL == f"http://{config.HAPROXY_HOST}:{config.HAPROXY_PORT}"


def test_pool_and_allowlist_are_sane_defaults():
    assert config.POOL_SIZE >= 1
    assert all(isinstance(c, str) and len(c) == 2 for c in config.COUNTRY_ALLOWLIST)


def test_scan_container_distinct_from_main():
    assert config.SCAN_CONTAINER != "amaterasu-arsenal"
```

- [ ] **Step 2: Run test to verify it fails**

Run (from parent dir): `python3 -m pytest amaterasu/arsenal/tests/test_egress_config.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.arsenal.egress'`

- [ ] **Step 3: Create the package + config**

`arsenal/egress/__init__.py`: empty file.

`arsenal/egress/config.py`:

```python
"""Constants for the containerized egress layer (VPNGate pool + ProtonVPN +
HAProxy). Imported by the fetcher, haproxy generator, runner wrapper, and the
orchestrator healthcheck."""
from __future__ import annotations

from pathlib import Path

EGRESS_MODES = ("proxy", "direct", "off")

# VPNGate pool
VPNGATE_CSV_URL = "https://www.vpngate.net/api/iphone/"
POOL_SIZE = 5                                   # gluetun egress containers in the pool
COUNTRY_ALLOWLIST = ("US", "NL", "JP", "CA", "GB")
MIN_SCORE = 1_000_000                            # VPNGate "Score" column floor
MIN_UPTIME_MS = 3_600_000                        # 1h uptime floor

# HAProxy front of the pool (one local endpoint, round-robin)
HAPROXY_HOST = "haproxy"
HAPROXY_PORT = 8888
PROXY_URL = f"http://{HAPROXY_HOST}:{HAPROXY_PORT}"

# Trusted tier + forward-looking raw-SYN scanner share the ProtonVPN container
SCAN_CONTAINER = "amaterasu-arsenal-scan"
PROTON_CONTAINER = "amaterasu-proton-egress"

# Generated artifacts (gitignored): .ovpn pool + rendered haproxy.cfg
EGRESS_DIR = Path(__file__).resolve().parent.parent / "docker" / "egress"
OVPN_POOL_DIR = EGRESS_DIR / "ovpn"
HAPROXY_CFG = EGRESS_DIR / "haproxy.cfg"
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_egress_config.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add arsenal/egress/__init__.py arsenal/egress/config.py arsenal/tests/test_egress_config.py
git commit -m "feat(amaterasu): egress layer config constants"
```

---

### Task 2: VPNGate CSV parser → filtered relay list

**Files:**
- Create: `arsenal/egress/vpngate.py`
- Create: `arsenal/tests/fixtures/vpngate_sample.csv`
- Test: `arsenal/tests/test_egress_vpngate.py`

**Interfaces:**
- Consumes: `COUNTRY_ALLOWLIST`, `MIN_SCORE`, `MIN_UPTIME_MS`, `POOL_SIZE`, `OVPN_POOL_DIR` from Task 1.
- Produces:
  - `parse_relays(csv_text: str) -> list[Relay]` where `Relay` is a dataclass `(host_ip: str, country: str, score: int, uptime_ms: int, ovpn_b64: str)`.
  - `select_relays(relays: list[Relay], *, allowlist, min_score, min_uptime, n) -> list[Relay]` — filtered + sorted by score desc, top `n`.
  - `write_pool(relays: list[Relay], out_dir: Path) -> list[Path]` — decode base64 → `<out_dir>/relay-<i>.ovpn`, return paths.

The VPNGate CSV begins with a `*vpn_servers` banner line, a `#HostName,IP,...` header line whose columns include `CountryShort`, `Score`, `Uptime`, and `OpenVPN_ConfigData_Base64`, then data rows; it ends with a `*` line. Parse by header-name, not fixed index.

- [ ] **Step 1: Create the fixture**

Create `arsenal/tests/fixtures/vpngate_sample.csv` (base64 below decodes to the literal text `OVPN_A` / `OVPN_B` / `OVPN_C` so the decode is assertable):

```
*vpn_servers
#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64
relayA,1.1.1.1,5000000,10,100,United States,US,3,7200000,9,9,2weeks,vol,msg,T1ZQTl9B
relayB,2.2.2.2,500,10,100,Netherlands,NL,3,7200000,9,9,2weeks,vol,msg,T1ZQTl9C
relayC,3.3.3.3,4000000,10,100,France,FR,3,7200000,9,9,2weeks,vol,msg,T1ZQTl9D
relayD,4.4.4.4,9000000,10,100,Japan,JP,3,500,9,9,2weeks,vol,msg,T1ZQTl9E
*
```

(`relayB` fails `MIN_SCORE`, `relayC` fails `COUNTRY_ALLOWLIST` (FR), `relayD` fails `MIN_UPTIME_MS`; only `relayA` survives the default filters.)

- [ ] **Step 2: Write the failing test**

Create `arsenal/tests/test_egress_vpngate.py`:

```python
from pathlib import Path

from amaterasu.arsenal.egress import vpngate
from amaterasu.arsenal.egress.config import (COUNTRY_ALLOWLIST, MIN_SCORE,
                                             MIN_UPTIME_MS)

FIXTURE = Path(__file__).parent / "fixtures" / "vpngate_sample.csv"


def test_parse_relays_reads_rows_by_header_name():
    relays = vpngate.parse_relays(FIXTURE.read_text())
    assert {r.country for r in relays} == {"US", "NL", "FR", "JP"}
    a = next(r for r in relays if r.host_ip == "1.1.1.1")
    assert a.score == 5_000_000
    assert a.uptime_ms == 7_200_000


def test_select_applies_country_score_uptime_filters_then_topn():
    relays = vpngate.parse_relays(FIXTURE.read_text())
    chosen = vpngate.select_relays(relays, allowlist=COUNTRY_ALLOWLIST,
                                   min_score=MIN_SCORE, min_uptime=MIN_UPTIME_MS, n=5)
    assert [r.host_ip for r in chosen] == ["1.1.1.1"]


def test_select_sorts_by_score_desc_and_caps_at_n():
    relays = vpngate.parse_relays(FIXTURE.read_text())
    # loosen filters so >1 survive, prove ordering + cap
    chosen = vpngate.select_relays(relays, allowlist=("US", "NL", "FR", "JP"),
                                   min_score=0, min_uptime=0, n=2)
    assert [r.host_ip for r in chosen] == ["4.4.4.4", "1.1.1.1"]  # 9M, 5M


def test_write_pool_decodes_base64_to_ovpn_files(tmp_path):
    relays = vpngate.parse_relays(FIXTURE.read_text())
    a = [r for r in relays if r.host_ip == "1.1.1.1"]
    paths = vpngate.write_pool(a, tmp_path)
    assert len(paths) == 1
    assert paths[0].read_text() == "OVPN_A"
    assert paths[0].name == "relay-0.ovpn"
```

- [ ] **Step 3: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_egress_vpngate.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.arsenal.egress.vpngate'`

- [ ] **Step 4: Write `arsenal/egress/vpngate.py`**

```python
"""Pull the public VPNGate relay list and materialize a filtered pool of .ovpn
configs for the gluetun egress containers. Parser is pure (takes CSV text) so
unit tests run offline against a fixture; only `fetch_csv` touches the network."""
from __future__ import annotations

import base64
import csv
import io
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from amaterasu.arsenal.egress.config import (COUNTRY_ALLOWLIST, MIN_SCORE,
                                             MIN_UPTIME_MS, OVPN_POOL_DIR,
                                             POOL_SIZE, VPNGATE_CSV_URL)


@dataclass
class Relay:
    host_ip: str
    country: str
    score: int
    uptime_ms: int
    ovpn_b64: str


def parse_relays(csv_text: str) -> list[Relay]:
    # Drop the leading "*vpn_servers" banner; the next line is the header that
    # starts with '#'. Strip that '#' so csv.DictReader keys are clean.
    lines = [ln for ln in csv_text.splitlines() if ln and not ln.startswith("*")]
    if not lines:
        return []
    lines[0] = lines[0].lstrip("#")
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    out: list[Relay] = []
    for row in reader:
        b64 = (row.get("OpenVPN_ConfigData_Base64") or "").strip()
        if not b64:
            continue
        try:
            out.append(Relay(
                host_ip=(row.get("IP") or "").strip(),
                country=(row.get("CountryShort") or "").strip(),
                score=int(row.get("Score") or 0),
                uptime_ms=int(row.get("Uptime") or 0),
                ovpn_b64=b64))
        except ValueError:
            continue
    return out


def select_relays(relays: list[Relay], *, allowlist=COUNTRY_ALLOWLIST,
                  min_score=MIN_SCORE, min_uptime=MIN_UPTIME_MS,
                  n=POOL_SIZE) -> list[Relay]:
    kept = [r for r in relays
            if r.country in allowlist and r.score >= min_score
            and r.uptime_ms >= min_uptime]
    kept.sort(key=lambda r: r.score, reverse=True)
    return kept[:n]


def write_pool(relays: list[Relay], out_dir: Path = OVPN_POOL_DIR) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for i, r in enumerate(relays):
        p = out_dir / f"relay-{i}.ovpn"
        p.write_bytes(base64.b64decode(r.ovpn_b64))
        paths.append(p)
    return paths


def fetch_csv(url: str = VPNGATE_CSV_URL, timeout: float = 30.0) -> str:
    with urllib.request.urlopen(url, timeout=timeout) as resp:   # noqa: S310
        return resp.read().decode("utf-8", "replace")


def refresh_pool() -> list[Path]:
    """Live entry point: fetch -> filter -> write the pool. Network-touching;
    not exercised by unit tests."""
    return write_pool(select_relays(parse_relays(fetch_csv())))
```

- [ ] **Step 5: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_egress_vpngate.py -v`
Expected: PASS (4 tests)

- [ ] **Step 6: Commit**

```bash
git add arsenal/egress/vpngate.py arsenal/tests/test_egress_vpngate.py arsenal/tests/fixtures/vpngate_sample.csv
git commit -m "feat(amaterasu): VPNGate relay fetcher + offline-tested filter/pool writer"
```

---

### Task 3: HAProxy config generator

**Files:**
- Create: `arsenal/egress/haproxy.py`
- Test: `arsenal/tests/test_egress_haproxy.py`

**Interfaces:**
- Consumes: `HAPROXY_PORT` from Task 1.
- Produces: `render_haproxy_cfg(backends: list[tuple[str, int]], *, frontend_port=HAPROXY_PORT) -> str` and `write_haproxy_cfg(backends, path) -> Path`. Each backend becomes a round-robin server line with a `check` (tcp health) so a dead relay is auto-ejected.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_egress_haproxy.py`:

```python
from amaterasu.arsenal.egress import haproxy


def test_render_includes_frontend_bind_and_roundrobin():
    cfg = haproxy.render_haproxy_cfg([("egress-1", 8888), ("egress-2", 8888)])
    assert "bind *:8888" in cfg
    assert "balance roundrobin" in cfg


def test_render_one_checked_server_per_backend():
    cfg = haproxy.render_haproxy_cfg([("egress-1", 8888), ("egress-2", 8888)])
    assert "server egress_0 egress-1:8888 check" in cfg
    assert "server egress_1 egress-2:8888 check" in cfg


def test_render_empty_backends_still_valid_skeleton():
    cfg = haproxy.render_haproxy_cfg([])
    assert "frontend egress_in" in cfg
    assert "backend egress_pool" in cfg


def test_write_haproxy_cfg_creates_file(tmp_path):
    p = haproxy.write_haproxy_cfg([("egress-1", 8888)], tmp_path / "haproxy.cfg")
    assert p.exists()
    assert "server egress_0 egress-1:8888 check" in p.read_text()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_egress_haproxy.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write `arsenal/egress/haproxy.py`**

```python
"""Render an haproxy.cfg that TCP round-robins over the gluetun HTTP proxies and
ejects a relay whose tunnel dropped (per-server `check`). Generated from the live
pool so backend count tracks the number of healthy egress containers."""
from __future__ import annotations

from pathlib import Path

from amaterasu.arsenal.egress.config import HAPROXY_PORT

_HEADER = """\
global
    log stdout format raw local0
defaults
    mode tcp
    timeout connect 5s
    timeout client 1m
    timeout server 1m
    default-server inter 5s fall 2 rise 2
"""


def render_haproxy_cfg(backends: list[tuple[str, int]], *,
                       frontend_port: int = HAPROXY_PORT) -> str:
    lines = [_HEADER,
             "frontend egress_in",
             f"    bind *:{frontend_port}",
             "    default_backend egress_pool",
             "",
             "backend egress_pool",
             "    balance roundrobin"]
    for i, (host, port) in enumerate(backends):
        lines.append(f"    server egress_{i} {host}:{port} check")
    return "\n".join(lines) + "\n"


def write_haproxy_cfg(backends: list[tuple[str, int]], path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_haproxy_cfg(backends), encoding="utf-8")
    return path
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_egress_haproxy.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add arsenal/egress/haproxy.py arsenal/tests/test_egress_haproxy.py
git commit -m "feat(amaterasu): HAProxy round-robin config generator with health-check eject"
```

---

### Task 4: Runner egress wrapper (default-deny, pure function)

**Files:**
- Create: `arsenal/egress/wrapper.py`
- Test: `arsenal/tests/test_egress_wrapper.py`

**Interfaces:**
- Consumes: `EGRESS_MODES`, `PROXY_URL`, `SCAN_CONTAINER` from Task 1.
- Produces:
  - dataclass `EgressPlan(container: str, argv: list[str], env: dict[str, str])`.
  - `plan_egress(tool: dict, parts: list[str], mode: str, *, main_container: str) -> EgressPlan`.
  - Rules:
    - `mode == "off"` → run in `main_container`, no proxy env, no wrap (bare IP — caller is responsible for the confirm gate; see Task 5).
    - `mode == "direct"` → run in `main_container`, no wrap, no proxy env (the container is netns-joined to ProtonVPN at compose level, so traffic is already tunneled). A `tool.get("raw_syn")` tool runs in `SCAN_CONTAINER` instead.
    - `mode == "proxy"` → if `tool.get("raw_syn")` is truthy → **raise** `EgressError` (raw SYN cannot traverse a proxy; operator must use `--egress direct`). Else: HTTP-capable tools get `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY=PROXY_URL` env; tools with `tool.get("ignores_proxy_env")` truthy are wrapped with `proxychains4 -q` (config baked into the image). Default for an HTTP tool is env injection.
    - Unknown `mode` not in `EGRESS_MODES` → **raise** `EgressError` (default-deny).

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_egress_wrapper.py`:

```python
import pytest

from amaterasu.arsenal.egress.wrapper import EgressError, plan_egress
from amaterasu.arsenal.egress.config import PROXY_URL, SCAN_CONTAINER

MAIN = "amaterasu-arsenal"
HTTP_TOOL = {"name": "httpx", "invoke": "httpx -u {target}"}
ENV_BLIND_TOOL = {"name": "sqlmap", "invoke": "sqlmap -u {target}", "ignores_proxy_env": True}
SYN_TOOL = {"name": "masscan", "invoke": "masscan {target}", "raw_syn": True}


def test_unknown_mode_is_denied():
    with pytest.raises(EgressError):
        plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "banana", main_container=MAIN)


def test_proxy_mode_injects_proxy_env_for_http_tool():
    plan = plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "proxy", main_container=MAIN)
    assert plan.container == MAIN
    assert plan.argv == ["httpx", "-u", "x"]
    assert plan.env["HTTP_PROXY"] == PROXY_URL
    assert plan.env["HTTPS_PROXY"] == PROXY_URL
    assert plan.env["ALL_PROXY"] == PROXY_URL


def test_proxy_mode_wraps_env_blind_tool_with_proxychains():
    plan = plan_egress(ENV_BLIND_TOOL, ["sqlmap", "-u", "x"], "proxy", main_container=MAIN)
    assert plan.argv[:2] == ["proxychains4", "-q"]
    assert plan.argv[2:] == ["sqlmap", "-u", "x"]


def test_proxy_mode_refuses_raw_syn_tool():
    with pytest.raises(EgressError):
        plan_egress(SYN_TOOL, ["masscan", "x"], "proxy", main_container=MAIN)


def test_direct_mode_runs_unwrapped_in_main_container():
    plan = plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "direct", main_container=MAIN)
    assert plan.container == MAIN
    assert plan.argv == ["httpx", "-u", "x"]
    assert plan.env == {}


def test_direct_mode_routes_raw_syn_to_scan_container():
    plan = plan_egress(SYN_TOOL, ["masscan", "x"], "direct", main_container=MAIN)
    assert plan.container == SCAN_CONTAINER
    assert plan.argv == ["masscan", "x"]


def test_off_mode_is_bare_no_proxy_env():
    plan = plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "off", main_container=MAIN)
    assert plan.container == MAIN
    assert plan.env == {}
    assert plan.argv == ["httpx", "-u", "x"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_egress_wrapper.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write `arsenal/egress/wrapper.py`**

```python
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
        # arsenal/arsenal-scan are netns-joined to ProtonVPN at compose level, so
        # traffic is already tunneled — no proxy env, no wrap. Raw SYN goes to the
        # scanner context which shares the proton netns with NET_RAW.
        if raw_syn:
            return EgressPlan(SCAN_CONTAINER, list(parts), {})
        return EgressPlan(main_container, list(parts), {})

    # mode == "proxy"
    if raw_syn:
        raise EgressError(
            f"{tool.get('name')} sends raw SYN — cannot traverse the proxy pool; "
            "use --egress direct")
    if tool.get("ignores_proxy_env"):
        return EgressPlan(main_container, ["proxychains4", "-q", *parts], {})
    return EgressPlan(main_container, list(parts),
                      {"HTTP_PROXY": PROXY_URL, "HTTPS_PROXY": PROXY_URL,
                       "ALL_PROXY": PROXY_URL})
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_egress_wrapper.py -v`
Expected: PASS (7 tests)

- [ ] **Step 5: Commit**

```bash
git add arsenal/egress/wrapper.py arsenal/tests/test_egress_wrapper.py
git commit -m "feat(amaterasu): default-deny egress planner (proxy/direct/off, raw-SYN refusal)"
```

---

### Task 5: Wire the egress planner into `run_tool` + `--egress` CLI

**Files:**
- Modify: `arsenal/runner.py` (`run_tool`, `_default_exec`, `exec_with_timeout`, `main`)
- Modify: `arsenal/config.py` (add `SCAN_CONTAINER` re-export for the runner)
- Test: `arsenal/tests/test_runner.py`

**Interfaces:**
- Consumes: `plan_egress`, `EgressError`, `EgressPlan` (Task 4); `EGRESS_MODES` (Task 1).
- Produces: `run_tool(..., egress: str = "off")` — the planner decides container/argv/env; `exec_fn` gains an optional `(parts, *, container, env)` signature via a new `make_exec(container, env)` factory. A `proxy`/`direct` `EgressError` returns a `ToolResult` with `exit_code=126, ran=False` (blocked, fail-closed). `off` against an in-scope target requires `allow_bare=True` else returns blocked.

- [ ] **Step 1: Add the failing tests**

Add to `arsenal/tests/test_runner.py`:

```python
from amaterasu.arsenal.egress.config import PROXY_URL, SCAN_CONTAINER


def _reg(extra=None):
    base = {"name": "httpx", "invoke": "httpx -u {target}", "scope_required": True,
            "safety": "active"}
    if extra:
        base.update(extra)
    return [base]


def test_proxy_egress_passes_proxy_env_to_exec():
    seen = {}

    def fake_exec(parts, *, container=None, env=None):
        seen["parts"], seen["container"], seen["env"] = parts, container, env
        return 0, "ok", ""

    res = run_tool("httpx", "https://api.t.com", registry=_reg(),
                   scope_check=lambda *_: True, exec_fn=fake_exec, egress="proxy")
    assert res.ran is True
    assert seen["env"]["HTTP_PROXY"] == PROXY_URL


def test_raw_syn_tool_blocked_on_proxy_egress():
    res = run_tool("masscan", "1.2.3.4",
                   registry=_reg({"name": "masscan", "invoke": "masscan {target}",
                                  "raw_syn": True}),
                   scope_check=lambda *_: True, exec_fn=lambda *a, **k: (0, "", ""),
                   egress="proxy")
    assert res.ran is False
    assert res.exit_code == 126


def test_direct_raw_syn_routes_to_scan_container():
    seen = {}

    def fake_exec(parts, *, container=None, env=None):
        seen["container"] = container
        return 0, "", ""

    run_tool("masscan", "1.2.3.4",
             registry=_reg({"name": "masscan", "invoke": "masscan {target}",
                            "raw_syn": True}),
             scope_check=lambda *_: True, exec_fn=fake_exec, egress="direct")
    assert seen["container"] == SCAN_CONTAINER


def test_off_egress_blocked_against_in_scope_target_without_allow_bare():
    res = run_tool("httpx", "https://api.t.com", registry=_reg(),
                   scope_check=lambda *_: True, exec_fn=lambda *a, **k: (0, "", ""),
                   egress="off")
    assert res.ran is False
    assert res.exit_code == 126
    assert "bare" in res.stderr.lower()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_runner.py -k "egress or raw_syn or bare" -v`
Expected: FAIL — `run_tool` has no `egress` kwarg / `exec_fn` not called with `container=`.

- [ ] **Step 3: Update `arsenal/runner.py`**

Replace the exec helpers and `run_tool` (lines 73–125) with egress-aware versions. First, the exec factory + updated defaults:

```python
def _default_exec(parts: list[str], *, container: str = CONTAINER,
                  env: dict | None = None) -> tuple[int, str, str]:
    import os
    full = ["docker", "exec"]
    for k, v in (env or {}).items():
        full += ["-e", f"{k}={v}"]
    full += [container] + parts
    p = subprocess.run(full, capture_output=True, text=True,
                       env={**os.environ})
    return p.returncode, p.stdout, p.stderr


def exec_with_timeout(seconds: float):
    """Return an exec_fn that runs `docker exec [-e ENV] <container> ...` with a
    timeout. Container + env are supplied by the egress planner per call."""
    def _exec(parts: list[str], *, container: str = CONTAINER,
              env: dict | None = None) -> tuple[int, str, str]:
        full = ["docker", "exec"]
        for k, v in (env or {}).items():
            full += ["-e", f"{k}={v}"]
        full += [container] + parts
        try:
            p = subprocess.run(full, capture_output=True, text=True, timeout=seconds)
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout if isinstance(exc.stdout, str) else (
                exc.stdout.decode("utf-8", "replace") if exc.stdout else "")
            return 124, out, f"timeout after {seconds}s"
    return _exec
```

Then `run_tool` (note the new `egress` + `allow_bare` params, the planner call, and the fail-closed branches):

```python
def run_tool(tool_name: str, target: str | None, extra_args=(), scope_file=None,
             confirm: bool = False, *, registry=None, scope_check=None,
             exec_fn=None, egress: str = "off", allow_bare: bool = False) -> ToolResult:
    from amaterasu.arsenal.egress.wrapper import EgressError, plan_egress
    tools = registry if registry is not None else load_registry()
    tool = index_by_name(tools)[tool_name]
    scope_check = scope_check or _default_scope_check
    exec_fn = exec_fn or _default_exec
    cmd = build_command(tool, target, extra_args)
    cmd_str = " ".join(cmd)

    if tool.get("scope_required", True):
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
    if egress == "off" and target and not allow_bare:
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

    start = time.monotonic()
    exit_code, out, err = exec_fn(plan.argv, container=plan.container, env=plan.env)
    return ToolResult(tool_name, target, cmd_str, exit_code, stdout=out, stderr=err,
                      duration_s=round(time.monotonic() - start, 3),
                      scope_ok=True, ran=True)
```

- [ ] **Step 4: Add the `--egress` CLI flag**

In `main()`, after the `--confirm` argument (line 173), add:

```python
    pr.add_argument("--egress", choices=["proxy", "direct", "off"], default="off",
                    help="egress tier: proxy=VPNGate rotation (recon), "
                         "direct=ProtonVPN (PoC/cred), off=BARE real IP (debug)")
    pr.add_argument("--i-know-this-leaks", action="store_true", dest="allow_bare",
                    help="allow --egress off against a real target (leaks real IP)")
```

And pass them through in the `run` branch (replace the `run_tool(...)` call at line 188):

```python
        res = run_tool(a.tool, a.target, a.args, scope_file=a.scope,
                       confirm=a.confirm, scope_check=sc,
                       egress=a.egress, allow_bare=a.allow_bare)
```

- [ ] **Step 5: Run the new tests + the full runner suite**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_runner.py -v`
Expected: all PASS — including the pre-existing tests (the default `egress="off"` with `allow_bare` defaulting False would now block pre-existing scope-pass tests that pass a target; **check**: if any existing test calls `run_tool` with a target and asserts `ran=True` without `egress`, update it to pass `egress="proxy"` or `allow_bare=True`. List them first with `grep -n "run_tool(" arsenal/tests/test_runner.py`).

- [ ] **Step 6: Commit**

```bash
git add arsenal/runner.py arsenal/tests/test_runner.py
git commit -m "feat(amaterasu): egress-aware run_tool + --egress CLI (fail-closed off/raw-SYN)"
```

---

### Task 6: Connectivity + leak healthcheck

**Files:**
- Create: `agent/vpn_check.py`
- Test: `agent/tests/test_vpn_check.py`

**Interfaces:**
- Produces:
  - `check_connectivity(endpoint: str, timeout: float = 3.0, *, run_fn=subprocess.run) -> bool` — true if a TCP connect to `host:port` of the proxy endpoint succeeds.
  - `egress_public_ip(*, fetch_fn) -> str | None` — returns the public IP seen through the egress (caller injects the fetcher; live impl GETs an ip-echo through the proxy).
  - `assert_not_real_ip(seen_ip: str | None, real_ip: str | None) -> bool` — true (safe) iff `seen_ip` is set and differs from `real_ip`. Used as the positive leak check.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_vpn_check.py`:

```python
from amaterasu.agent.vpn_check import (assert_not_real_ip, check_connectivity,
                                       egress_public_ip)


def test_check_connectivity_true_on_returncode_zero():
    class _P:
        returncode = 0
    assert check_connectivity("haproxy:8888", run_fn=lambda *a, **k: _P()) is True


def test_check_connectivity_false_on_nonzero():
    class _P:
        returncode = 1
    assert check_connectivity("haproxy:8888", run_fn=lambda *a, **k: _P()) is False


def test_check_connectivity_false_on_exception():
    def boom(*a, **k):
        raise OSError("no route")
    assert check_connectivity("haproxy:8888", run_fn=boom) is False


def test_egress_public_ip_returns_fetched_ip():
    assert egress_public_ip(fetch_fn=lambda: "203.0.113.9") == "203.0.113.9"


def test_egress_public_ip_none_on_fetch_failure():
    def boom():
        raise OSError("down")
    assert egress_public_ip(fetch_fn=boom) is None


def test_assert_not_real_ip_safe_when_different():
    assert assert_not_real_ip("203.0.113.9", "198.51.100.2") is True


def test_assert_not_real_ip_unsafe_when_same_or_missing():
    assert assert_not_real_ip("198.51.100.2", "198.51.100.2") is False
    assert assert_not_real_ip(None, "198.51.100.2") is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_vpn_check.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.agent.vpn_check'`

- [ ] **Step 3: Write `agent/vpn_check.py`**

```python
"""Egress healthcheck + positive leak check. The host has no VPN, so before any
tool runs against a target the orchestrator confirms (a) the selected egress
endpoint is reachable and (b) the public IP seen through it is NOT the operator's
real IP. All side-effecting calls are injectable so unit tests run offline."""
from __future__ import annotations

import subprocess


def check_connectivity(endpoint: str, timeout: float = 3.0, *,
                       run_fn=subprocess.run) -> bool:
    """True if a TCP connect to endpoint 'host:port' succeeds within timeout."""
    host, _, port = endpoint.partition(":")
    port = port or "8888"
    try:
        p = run_fn(["nc", "-z", "-w", str(int(timeout)), host, port],
                   capture_output=True, timeout=timeout + 1)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return getattr(p, "returncode", 1) == 0


def egress_public_ip(*, fetch_fn) -> str | None:
    """Public IP seen through the egress. `fetch_fn` performs the actual GET
    (through the proxy) and returns the IP string; any failure → None."""
    try:
        ip = fetch_fn()
    except Exception:
        return None
    return (ip or "").strip() or None


def assert_not_real_ip(seen_ip: str | None, real_ip: str | None) -> bool:
    """Safe iff we positively saw a public IP and it differs from the real one."""
    return bool(seen_ip) and seen_ip != real_ip
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_vpn_check.py -v`
Expected: PASS (7 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/vpn_check.py agent/tests/test_vpn_check.py
git commit -m "feat(amaterasu): egress connectivity + positive real-IP leak check"
```

---

### Task 7: Orchestrator — connectivity gate + honest fail state

**Files:**
- Modify: `agent/orchestrator.py` (`run()` signature + the fingerprint phase block)
- Test: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `check_connectivity` (Task 6); `PROXY_URL` (Task 1).
- Produces: `run(..., egress: str = "off", vpn_check_fn=None)` — when `egress != "off"`, before fingerprint dispatch the orchestrator calls `vpn_check_fn()`; if it returns False the fingerprint targets for this run are marked `fingerprint_failed=True` (durable in `state.json`) and the phase is skipped honestly (no dispatch, no silent direct fallback). `vpn_check_fn` defaults to a closure over `check_connectivity(PROXY_URL)` so tests inject a fake.

- [ ] **Step 1: Find the fingerprint block and `run()` signature**

Run: `grep -n "def run(\|fingerprint\|ThreadPoolExecutor" amaterasu/agent/orchestrator.py | head`
Note the `run()` def line and the `if "fingerprint" in phases:` line for the edits below. (The fingerprint phase is today a parallel `ThreadPoolExecutor` sweep — keep it; only add the pre-sweep gate.)

- [ ] **Step 2: Write the failing test**

Add to `agent/tests/test_orchestrator.py`:

```python
def test_egress_down_marks_fingerprint_failed_no_dispatch(tmp_path):
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    dispatched = {"fp": False}

    def fp_runner(tool, target):           # would be hit only if fingerprint dispatched
        dispatched["fp"] = True
        return _Res("")

    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"], max_hunts=0,
               egress="proxy", vpn_check_fn=lambda: False)

    sub = next(s for s in apex.state["subdomains"] if s["host"] == "api.t.com")
    sd = apex.subdomain("api.t.com")
    assert sd.state.get("fingerprint_failed") is True
    assert sd.state.get("fingerprint") is None


def test_egress_up_runs_fingerprint_normally(tmp_path):
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"], max_hunts=0,
               egress="proxy", vpn_check_fn=lambda: True)

    sd = apex.subdomain("api.t.com")
    assert sd.state.get("fingerprint_failed") is not True
```

(If `_Res` / `FakeProvider` / `run` aren't already imported at the top of `test_orchestrator.py`, they are — this file already uses them; match the existing import block.)

- [ ] **Step 3: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k "egress_down or egress_up" -v`
Expected: FAIL — `run()` has no `egress` / `vpn_check_fn` kwargs.

- [ ] **Step 4: Extend `run()` signature**

Add to the `run(...)` keyword params (after the existing `event_log` param):

```python
        egress: str = "off",
        vpn_check_fn=None,
```

And near the top of `run()` (after `phases` is resolved), add the default:

```python
    if vpn_check_fn is None:
        from amaterasu.agent.vpn_check import check_connectivity
        from amaterasu.arsenal.egress.config import PROXY_URL
        vpn_check_fn = lambda: check_connectivity(PROXY_URL)
```

- [ ] **Step 5: Add the gate at the top of the fingerprint block**

Immediately inside `if "fingerprint" in phases:` (before the `ThreadPoolExecutor` sweep), add:

```python
        if egress != "off" and not vpn_check_fn():
            # Host has no VPN; egress is down. Fail closed: mark this run's
            # fingerprint targets failed (durable, queryable) and skip the sweep
            # rather than dispatch tools that would leak the bare real IP.
            for s in apex.state["subdomains"]:
                sd = apex.subdomain(s["host"])
                if not sd.state.get("fingerprint"):
                    sd.state["fingerprint_failed"] = True
                    sd.save()
            print("orchestrator: egress down — fingerprint skipped, hosts marked "
                  "fingerprint_failed (fail-closed, no bare-IP dispatch)")
        else:
            ... # existing ThreadPoolExecutor fingerprint sweep stays here, unchanged
```

(Indent the existing sweep under the new `else:`. Do not change the sweep body.)

- [ ] **Step 6: Run the new tests + the full agent suite**

Run: `python3 -m pytest amaterasu/agent/tests -v`
Expected: all PASS — existing tests default `egress="off"`, so the gate is skipped and their behavior is unchanged.

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(amaterasu): fingerprint egress gate — honest fail-closed on tunnel loss"
```

---

### Task 8: Compose — egress pool, ProtonVPN, HAProxy, arsenal rewiring

**Files:**
- Modify: `arsenal/docker/docker-compose.yml`
- Create: `arsenal/docker/arsenal-firewall.sh`
- Create: `arsenal/docker/proxychains.conf`
- Modify: `.gitignore` (ignore generated `arsenal/docker/egress/`)

**Interfaces:** none (infra). Verified by `docker compose config` + the manual leak test in Task 9.

This task has no unit test — it is Docker infra. Each step is concrete YAML/script content; verification is `docker compose config` (syntactic) and Task 9 (behavioral). Commit only after `docker compose config` succeeds.

- [ ] **Step 1: Add the proxychains config**

Create `arsenal/docker/proxychains.conf` (baked into the arsenal image; points at HAProxy):

```
strict_chain
quiet_mode
proxy_dns
tcp_read_time_out 15000
tcp_connect_time_out 8000
[ProxyList]
http haproxy 8888
```

- [ ] **Step 2: Add the arsenal default-deny egress firewall**

Create `arsenal/docker/arsenal-firewall.sh` (entrypoint shim — drops all egress except to the haproxy service, so a tool that ignores the proxy env cannot reach a target and thus cannot leak the bare IP):

```bash
#!/usr/bin/env sh
# Default-DROP egress for the main arsenal container. The host has no VPN, so a
# tool that bypasses HTTP_PROXY must NOT be able to reach the internet directly.
# Allow only: loopback, DNS to the docker resolver, and TCP to the haproxy front.
set -e
HAPROXY_HOST="${HAPROXY_HOST:-haproxy}"
HAPROXY_PORT="${HAPROXY_PORT:-8888}"

iptables -P OUTPUT DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
# docker embedded DNS (127.0.0.11) so proxychains/proxy_dns + name resolution work
iptables -A OUTPUT -d 127.0.0.11 -j ACCEPT
# the only permitted destination: the haproxy egress front
for ip in $(getent hosts "$HAPROXY_HOST" | awk '{print $1}'); do
    iptables -A OUTPUT -p tcp -d "$ip" --dport "$HAPROXY_PORT" -j ACCEPT
done
exec "$@"
```

Make it executable: `chmod +x arsenal/docker/arsenal-firewall.sh`

- [ ] **Step 3: Rewrite `docker-compose.yml`**

Replace the entire file with (concrete, no placeholders — `${N}` relays expressed as explicit `egress-1..egress-3`; expand to `POOL_SIZE` by copy if desired):

```yaml
services:
  # ── Egress pool: each = one VPNGate relay, killswitch on, HTTP proxy out ──────
  egress-1: &egress
    image: qmcgaw/gluetun:latest
    cap_add: [NET_ADMIN]
    devices: [/dev/net/tun:/dev/net/tun]
    environment:
      VPN_SERVICE_PROVIDER: custom
      VPN_TYPE: openvpn
      OPENVPN_CUSTOM_CONFIG: /gluetun/relay-0.ovpn
      FIREWALL: "on"
      HTTPPROXY: "on"
      HTTPPROXY_LISTENING_ADDRESS: ":8888"
    volumes:
      - ./egress/ovpn/relay-0.ovpn:/gluetun/relay-0.ovpn:ro
    healthcheck:
      test: ["CMD", "wget", "-qO-", "https://api.ipify.org"]
      interval: 30s
      timeout: 10s
      retries: 3
    restart: unless-stopped

  egress-2:
    <<: *egress
    environment:
      VPN_SERVICE_PROVIDER: custom
      VPN_TYPE: openvpn
      OPENVPN_CUSTOM_CONFIG: /gluetun/relay-1.ovpn
      FIREWALL: "on"
      HTTPPROXY: "on"
      HTTPPROXY_LISTENING_ADDRESS: ":8888"
    volumes:
      - ./egress/ovpn/relay-1.ovpn:/gluetun/relay-1.ovpn:ro

  egress-3:
    <<: *egress
    environment:
      VPN_SERVICE_PROVIDER: custom
      VPN_TYPE: openvpn
      OPENVPN_CUSTOM_CONFIG: /gluetun/relay-2.ovpn
      FIREWALL: "on"
      HTTPPROXY: "on"
      HTTPPROXY_LISTENING_ADDRESS: ":8888"
    volumes:
      - ./egress/ovpn/relay-2.ovpn:/gluetun/relay-2.ovpn:ro

  # ── Trusted tier (ProtonVPN) — powers --egress direct AND the raw-SYN scanner ─
  proton-egress:
    image: qmcgaw/gluetun:latest
    container_name: amaterasu-proton-egress
    cap_add: [NET_ADMIN, NET_RAW]
    devices: [/dev/net/tun:/dev/net/tun]
    environment:
      VPN_SERVICE_PROVIDER: protonvpn
      VPN_TYPE: wireguard
      WIREGUARD_PRIVATE_KEY: ${PROTONVPN_WIREGUARD_PRIVATE_KEY:-}
      FIREWALL: "on"
    healthcheck:
      test: ["CMD", "wget", "-qO-", "https://api.ipify.org"]
      interval: 30s
      timeout: 10s
      retries: 3
    restart: unless-stopped

  # ── Round-robin front of the VPNGate pool (auto-ejects a dead relay) ─────────
  haproxy:
    image: haproxy:2.9-alpine
    container_name: amaterasu-haproxy
    depends_on: [egress-1, egress-2, egress-3]
    volumes:
      - ./egress/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro
    restart: unless-stopped

  # ── Main arsenal: NO host network; default-deny egress except via haproxy ────
  amaterasu-arsenal:
    build:
      context: .
      dockerfile: Dockerfile
      args:
        WITH_METASPLOIT: "true"
    image: amaterasu-arsenal:latest
    container_name: amaterasu-arsenal
    hostname: amaterasu-arsenal
    stdin_open: true
    tty: true
    cap_add: [NET_ADMIN]
    depends_on:
      haproxy:
        condition: service_started
    environment:
      HAPROXY_HOST: haproxy
      HAPROXY_PORT: "8888"
      HTTP_PROXY: http://haproxy:8888
      HTTPS_PROXY: http://haproxy:8888
    entrypoint: ["/workspace/amaterasu/arsenal/docker/arsenal-firewall.sh"]
    volumes:
      - ${AMATERASU_DIR:-../..}:/workspace
    command: sleep infinity

  # ── Raw-SYN scanner: shares ProtonVPN netns (masscan/SYN ride the tunnel) ────
  amaterasu-arsenal-scan:
    image: amaterasu-arsenal:latest
    container_name: amaterasu-arsenal-scan
    network_mode: "container:amaterasu-proton-egress"
    depends_on:
      proton-egress:
        condition: service_healthy
    cap_add: [NET_RAW, NET_ADMIN]
    volumes:
      - ${AMATERASU_DIR:-../..}:/workspace
    command: sleep infinity
```

- [ ] **Step 4: Ignore generated egress artifacts**

Add to `.gitignore`:

```
arsenal/docker/egress/
```

- [ ] **Step 5: Validate compose syntax**

Run (needs a placeholder pool so the volume mounts resolve):

```bash
mkdir -p arsenal/docker/egress/ovpn
printf 'client\n' | tee arsenal/docker/egress/ovpn/relay-0.ovpn \
  arsenal/docker/egress/ovpn/relay-1.ovpn arsenal/docker/egress/ovpn/relay-2.ovpn >/dev/null
python3 -c "from amaterasu.arsenal.egress.haproxy import write_haproxy_cfg; \
write_haproxy_cfg([('egress-1',8888),('egress-2',8888),('egress-3',8888)], \
'amaterasu/arsenal/docker/egress/haproxy.cfg')"   # run from parent dir
docker compose -f arsenal/docker/docker-compose.yml config >/dev/null && echo "compose OK"
```

Expected: `compose OK` (no YAML/interpolation errors). The placeholder `.ovpn`/`haproxy.cfg` are gitignored.

- [ ] **Step 6: Commit**

```bash
git add arsenal/docker/docker-compose.yml arsenal/docker/arsenal-firewall.sh \
        arsenal/docker/proxychains.conf .gitignore
git commit -m "feat(amaterasu): containerized egress mesh — gluetun pool + proton + haproxy, arsenal default-deny"
```

---

### Task 9: Pool/HAProxy generator CLI + manual leak verification

**Files:**
- Create: `arsenal/egress/build_pool.py` (CLI: refresh VPNGate pool → write `.ovpn` + `haproxy.cfg`)
- Create: `docs/egress-bringup.md` (operator runbook + leak test)
- Test: `arsenal/tests/test_egress_build_pool.py`

**Interfaces:**
- Consumes: `vpngate.select_relays`/`write_pool` (Task 2), `haproxy.write_haproxy_cfg` (Task 3), `OVPN_POOL_DIR`/`HAPROXY_CFG` (Task 1).
- Produces: `build_pool(relays) -> tuple[list[Path], Path]` — writes the `.ovpn` pool and a matching `haproxy.cfg` whose backends are `egress-1..N` on 8888.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_egress_build_pool.py`:

```python
from amaterasu.arsenal.egress.build_pool import build_pool
from amaterasu.arsenal.egress.vpngate import Relay
import base64


def test_build_pool_writes_ovpn_and_matching_haproxy(tmp_path, monkeypatch):
    import amaterasu.arsenal.egress.build_pool as bp
    monkeypatch.setattr(bp, "OVPN_POOL_DIR", tmp_path / "ovpn")
    monkeypatch.setattr(bp, "HAPROXY_CFG", tmp_path / "haproxy.cfg")
    relays = [Relay("1.1.1.1", "US", 9, 9, base64.b64encode(b"A").decode()),
              Relay("2.2.2.2", "NL", 9, 9, base64.b64encode(b"B").decode())]
    ovpns, cfg = build_pool(relays)
    assert [p.name for p in ovpns] == ["relay-0.ovpn", "relay-1.ovpn"]
    text = cfg.read_text()
    assert "server egress_0 egress-1:8888 check" in text
    assert "server egress_1 egress-2:8888 check" in text
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_egress_build_pool.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write `arsenal/egress/build_pool.py`**

```python
"""CLI: refresh the VPNGate pool and render a matching haproxy.cfg. The HAProxy
backends are named egress-1..N to match the compose service names; backend count
follows the number of .ovpn configs actually written."""
from __future__ import annotations

import sys
from pathlib import Path

from amaterasu.arsenal.egress.config import (HAPROXY_CFG, HAPROXY_PORT,
                                             OVPN_POOL_DIR)
from amaterasu.arsenal.egress.haproxy import write_haproxy_cfg
from amaterasu.arsenal.egress.vpngate import (Relay, fetch_csv, parse_relays,
                                              select_relays, write_pool)


def build_pool(relays: list[Relay]) -> tuple[list[Path], Path]:
    ovpns = write_pool(relays, OVPN_POOL_DIR)
    backends = [(f"egress-{i + 1}", HAPROXY_PORT) for i in range(len(ovpns))]
    cfg = write_haproxy_cfg(backends, HAPROXY_CFG)
    return ovpns, cfg


def main(argv: list[str] | None = None) -> int:
    relays = select_relays(parse_relays(fetch_csv()))
    if not relays:
        print("no VPNGate relays passed the filters — widen COUNTRY_ALLOWLIST / "
              "lower MIN_SCORE in arsenal/egress/config.py", file=sys.stderr)
        return 1
    ovpns, cfg = build_pool(relays)
    print(f"wrote {len(ovpns)} relay configs -> {OVPN_POOL_DIR}")
    print(f"wrote haproxy.cfg ({len(ovpns)} backends) -> {cfg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/arsenal/tests/test_egress_build_pool.py -v`
Expected: PASS

- [ ] **Step 5: Write the operator runbook + leak test**

Create `docs/egress-bringup.md`:

```markdown
# Egress layer — bring-up & leak test

The host runs NO VPN. The egress layer is the only thing between a tool and your
real IP. Verify it before hunting.

## 1. Build the VPNGate pool + haproxy.cfg
From the PARENT dir of this repo:
    python3 -m amaterasu.arsenal.egress.build_pool
Writes `arsenal/docker/egress/ovpn/relay-*.ovpn` and `arsenal/docker/egress/haproxy.cfg`.
Re-run any time to refresh (relays die often).

## 2. ProtonVPN creds (trusted tier)
Put your ProtonVPN WireGuard key in the gitignored `.env`:
    PROTONVPN_WIREGUARD_PRIVATE_KEY=...

## 3. Bring it up
    docker compose -f arsenal/docker/docker-compose.yml up -d
Wait for `proton-egress` and `egress-*` to report healthy:
    docker compose -f arsenal/docker/docker-compose.yml ps

## 4. LEAK TEST (do this before every engagement)
Find your real IP first (on the host, no VPN): `curl -s https://api.ipify.org`

a) proxy tier must show a VPNGate IP (NOT your real IP):
    docker exec -e HTTP_PROXY=http://haproxy:8888 -e HTTPS_PROXY=http://haproxy:8888 \
      amaterasu-arsenal curl -s https://api.ipify.org ; echo
b) bypass attempt must FAIL (default-deny firewall — proves no bare-IP leak):
    docker exec amaterasu-arsenal curl -s --max-time 8 https://api.ipify.org ; echo "exit=$?"
   Expected: empty output, non-zero exit (blocked).
c) direct tier (scanner netns) must show your ProtonVPN IP:
    docker exec amaterasu-arsenal-scan curl -s https://api.ipify.org ; echo

If (b) returns ANY IP, STOP — the firewall is not sealing egress; do not hunt.
```

- [ ] **Step 6: Commit**

```bash
git add arsenal/egress/build_pool.py arsenal/tests/test_egress_build_pool.py docs/egress-bringup.md
git commit -m "feat(amaterasu): egress pool builder CLI + operator leak-test runbook"
```

---

### Task 10: `.env.example` + docs

**Files:**
- Modify: `.env.example`
- Modify: `CLAUDE.md` (Commands section — note `--egress` + bring-up)

**Interfaces:** none.

- [ ] **Step 1: Extend `.env.example`**

Append to `.env.example`:

```
# ProtonVPN — powers `--egress direct` (trusted tier) and the masscan/SYN tunnel.
# Free tier gives a WireGuard config in the Proton dashboard. Leave unset to
# disable the direct tier (it will refuse rather than fall back to a bare IP).
PROTONVPN_WIREGUARD_PRIVATE_KEY=your-wireguard-private-key-here
# OpenVPN alternative (if not using WireGuard):
# OPENVPN_USER=...
# OPENVPN_PASSWORD=...
```

- [ ] **Step 2: Add an Egress section to `CLAUDE.md` Commands**

Under the `# RAG / arsenal` block in `CLAUDE.md`, add:

```bash
# egress (host runs NO VPN — egress layer is the only IP cover; see docs/egress-bringup.md)
python3 -m amaterasu.arsenal.egress.build_pool        # refresh VPNGate pool + haproxy.cfg
docker compose -f arsenal/docker/docker-compose.yml up -d
python3 -m amaterasu.arsenal.runner run httpx --target https://x --egress proxy   # rotated recon
python3 -m amaterasu.arsenal.runner run sqlmap --target https://x --egress direct # trusted PoC
# --egress off = BARE real IP (debug only; refuses a real target without --i-know-this-leaks)
```

- [ ] **Step 3: Run the full suite as a final regression**

Run: `python3 -m pytest amaterasu/agent/tests amaterasu/arsenal/tests -v`
Expected: all PASS.

- [ ] **Step 4: Commit**

```bash
git add .env.example CLAUDE.md
git commit -m "docs(amaterasu): document ProtonVPN .env keys + --egress usage"
```

---

## Self-Review

**Spec coverage:**
- Egress tiers (proxy/direct/off) → Tasks 1, 4, 5. ✅
- VPNGate pool fetcher → Task 2. ✅
- HAProxy round-robin + auto-eject → Tasks 3, 8. ✅
- Dedicated masscan/SYN tunnel (proton-egress + arsenal-scan netns) → Tasks 4, 8. ✅ (no curated tool sets `raw_syn` today; wired forward-looking.)
- Arsenal default-deny firewall (no-host-VPN seal) → Task 8 (`arsenal-firewall.sh`). ✅
- Runner default-deny wrapper → Tasks 4, 5. ✅
- Pre-run positive leak check → Task 6 (`assert_not_real_ip`) + Task 9 runbook. ✅
- `check_connectivity` + honest fail state → Tasks 6, 7. ✅
- Killswitch fail-closed → Task 8 (`FIREWALL: "on"`). ✅
- `.env` ProtonVPN creds → Tasks 8, 10. ✅
- `off` = bare IP, confirm-gated, no silent fallback → Tasks 5, 7. ✅
- depends_on bootstrap gating → Task 8. ✅
- Scope gate / ROE / post-PoC audit untouched → no task modifies them. ✅

**Abandoned (per spec §9) — intentionally NOT in this plan:** triage/hunt queues, batch fingerprint producer/consumer, per-host phase telemetry, transcript writer, `TRIAGE_SONNET_CAP` refactor. The fingerprint phase stays today's parallel sweep; only a pre-sweep egress gate is added (Task 7).

**Placeholder scan:** no TBD/TODO; every code/YAML/script step carries full content. The `assert_not_real_ip` positive leak check is wired in the Task 9 runbook for operator use; integrating it into the orchestrator's per-dispatch path is deliberately left as a follow-up (Task 7 gates on connectivity; the IP-equality assertion needs the operator's known real IP, which is environment-specific — documented in the runbook rather than hardcoded).

**Type consistency:** `plan_egress`/`EgressPlan`/`EgressError` names match across Tasks 4–5; `exec_fn(parts, *, container, env)` signature is consistent in Tasks 4–5; `check_connectivity(endpoint, ...)` matches Tasks 6–7; `build_pool` / `write_pool` / `write_haproxy_cfg` names match across Tasks 2, 3, 9.

## Notes resolved from the spec's open questions
- `vpngate_fetch.py` home → `arsenal/egress/vpngate.py` (cohesive egress package).
- Pool `N` default → `POOL_SIZE = 5`; country allowlist `("US","NL","JP","CA","GB")` (config.py, easy to change).
- HAProxy cfg generated by `build_pool` (Task 9), backends track the written pool.
- proxychains conf → static file baked into the image (`arsenal/docker/proxychains.conf`), pointing at the stable `haproxy:8888` endpoint (the pool churns behind HAProxy, so the arsenal-side proxy target never changes).
