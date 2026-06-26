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
