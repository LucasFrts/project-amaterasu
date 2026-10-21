"""Two-level file blackboard: Apex (whole target) + Subdomain (per host)."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from amaterasu.agent.config import PROBE_MEMORY_CAP


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _save_atomic(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(path)


class Subdomain:
    def __init__(self, apex_dir: Path, host: str):
        self.dir = apex_dir / host
        self.path = self.dir / "state.json"
        if self.path.exists():
            self.state = json.loads(self.path.read_text())
        else:
            self.state = {"host": host, "phase": "init", "surface": [],
                          "fingerprint": {}, "suspected": [],
                          "tested": [], "candidates": [], "confirmed": []}
            self.save()
        for k, default in (("fingerprint", {}), ("suspected", []),
                           ("hypotheses", []), ("probe_memory", []),
                           ("battery", {})):
            self.state.setdefault(k, default)

    def save(self) -> None:
        _save_atomic(self.path, self.state)

    def add_surface(self, items: list[dict]) -> None:
        seen = {(s["url"], s.get("param", ""), s.get("vuln_class", ""))
                for s in self.state["surface"]}
        for it in items:
            key = (it["url"], it.get("param", ""), it.get("vuln_class", ""))
            if key not in seen:
                seen.add(key)
                self.state["surface"].append(it)
        self.save()

    def set_fingerprint(self, fp: dict) -> None:
        self.state["fingerprint"] = fp
        self.save()

    def get_fingerprint(self) -> dict:
        return self.state.get("fingerprint") or {}

    def get_suspected(self) -> list:
        return self.state.get("suspected") or []

    def get_battery(self) -> dict:
        return self.state.get("battery") or {}

    def get_scenarios(self, key: str) -> list:
        return (self.state.get("payload_scenarios") or {}).get(key) or []

    def set_suspected(self, items: list[dict]) -> None:
        self.state["suspected"] = items
        self.save()

    def set_battery(self, brief: dict) -> None:
        """Persist the deterministic battery brief the hunt reads before dispatch:
        {confirmed_classes, signals, cleared_classes, staged_candidates, results}."""
        self.state["battery"] = brief
        self.save()

    def set_scenarios(self, key: str, scenarios: list[dict]) -> None:
        """Persist the forged payload scenarios for one (host, class, tech) key so a
        run is auditable and replayable from state alone."""
        self.state.setdefault("payload_scenarios", {})[key] = scenarios
        self.save()

    def mark_tested(self, key: str) -> None:
        if key not in self.state["tested"]:
            self.state["tested"].append(key)
            self.save()

    def is_tested(self, key: str) -> bool:
        return key in self.state["tested"]

    def add_candidate(self, cand: dict) -> None:
        self.state["candidates"].append(cand)
        self.save()

    def add_hypothesis(self, cand: dict, gate_result: dict) -> None:
        """Record a candidate the evidence gate demoted. Logged for observability;
        never validated or reported."""
        self.state["hypotheses"].append({**cand, "_gate": gate_result})
        self.save()

    def add_probe_memory(self, entry: dict) -> None:
        """Append a compact probe record, ring-capped so the per-host body the hunt
        consumes stays small."""
        mem = self.state["probe_memory"]
        mem.append(entry)
        if len(mem) > PROBE_MEMORY_CAP:
            del mem[:len(mem) - PROBE_MEMORY_CAP]
        self.save()

    def confirm(self, finding: dict) -> bool:
        """Append a confirmed finding, canonicalizing its vuln_class and SKIPPING a
        duplicate of one already confirmed (same class-family + endpoint) — one vuln
        promoted under sibling labels for the same endpoint is a false positive.
        Returns True if it was added, False if deduped."""
        from amaterasu.agent.finding_gate import (canonical_finding_class,
                                                  is_duplicate_finding)
        finding = {**finding,
                   "vuln_class": canonical_finding_class(finding.get("vuln_class", ""))}
        if is_duplicate_finding(finding, self.state["confirmed"]):
            return False
        self.state["confirmed"].append(finding)
        self.save()
        return True


class Apex:
    def __init__(self, target_dir: Path):
        self.dir = Path(target_dir)
        self.path = self.dir / "state.json"
        self._lock = threading.Lock()
        if self.path.exists():
            self.state = json.loads(self.path.read_text())
        else:
            self.state = {"name": self.dir.name, "phase": "init", "created": _now(),
                          "scope": {"in": [], "out": []},
                          "subdomains": [], "confirmed": []}
            self.save()

    def save(self) -> None:
        with self._lock:
            _save_atomic(self.path, self.state)

    def set_phase(self, phase: str) -> None:
        self.state["phase"] = phase
        self.save()

    def get_phase(self) -> str:
        return self.state.get("phase") or "init"

    def add_subdomain(self, host: str, live: bool, tech: list[str], tier: str = "core") -> None:
        if any(s["host"] == host for s in self.state["subdomains"]):
            return
        self.state["subdomains"].append(
            {"host": host, "live": live, "tech": tech, "status": "new", "tier": tier,
             "variant_of": None})
        self.save()

    def tag_language_variants(self, apex_host: str) -> dict[str, str]:
        """Mark language-variant subdomains (pt./de.<apex>) with variant_of=canonical
        so fingerprint/hunt skip them and only the canonical app is tested. Returns
        {variant_host: canonical_host}. Idempotent."""
        from amaterasu.agent.langgroup import group_variants
        vmap = group_variants({s["host"] for s in self.state["subdomains"]}, apex_host)
        for s in self.state["subdomains"]:
            s["variant_of"] = vmap.get(s["host"])
        self.save()
        return vmap

    def subdomain(self, host: str) -> Subdomain:
        return Subdomain(self.dir, host)

    def rollup(self) -> None:
        """Aggregate confirmed findings from every subdomain folder into the apex."""
        rolled = []
        for sub in self.state["subdomains"]:
            sd = self.subdomain(sub["host"])
            for f in sd.state["confirmed"]:
                rolled.append({**f, "host": sub["host"]})
        # also pick up confirmed in subfolders not yet in subdomains[] (created ad hoc)
        for child in self.dir.iterdir() if self.dir.exists() else []:
            sp = child / "state.json"
            if child.is_dir() and sp.exists():
                st = json.loads(sp.read_text())
                for f in st.get("confirmed", []):
                    if not any(r["host"] == st.get("host") and r.get("poc") == f.get("poc")
                               for r in rolled):
                        rolled.append({**f, "host": st.get("host")})
        # fold cross-owner findings emitted on the swarm bus (multi-terminal),
        # deduped by the same fingerprint the finding gate uses
        from amaterasu.agent import swarm_bus
        from amaterasu.agent.finding_gate import is_duplicate_finding
        for rec in swarm_bus.read(self.dir, kinds={"finding"}):
            f = rec.get("detail") or {}
            if not f or is_duplicate_finding(f, rolled):
                continue
            rolled.append({**f, "source": "bus", "owner": rec.get("owner")})
        self.state["confirmed"] = rolled
        self.save()
