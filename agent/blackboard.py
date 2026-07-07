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
                           ("hypotheses", []), ("probe_memory", [])):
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

    def set_suspected(self, items: list[dict]) -> None:
        self.state["suspected"] = items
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

    def confirm(self, finding: dict) -> None:
        self.state["confirmed"].append(finding)
        self.save()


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
                          "subdomains": [], "intel": [], "confirmed": []}
            self.save()

    def save(self) -> None:
        with self._lock:
            _save_atomic(self.path, self.state)

    def set_phase(self, phase: str) -> None:
        self.state["phase"] = phase
        self.save()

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

    def add_intel(self, item: dict) -> None:
        # Dedup on all stable identifying fields so analyst hits (target/ref/source)
        # AND manual intel (target/cve/skill) each dedup correctly — without
        # collapsing distinct RAG hits from one query down to a single entry.
        def _key(d: dict):
            return (d.get("target"), d.get("ref"), d.get("cve"),
                    d.get("skill"), d.get("source"))
        if _key(item) not in {_key(i) for i in self.state["intel"]}:
            self.state["intel"].append(item)
            self.save()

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
        self.state["confirmed"] = rolled
        self.save()
