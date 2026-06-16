"""Build the tool candidate pool from external_arsenal.sh + cbb runners + scripts."""
from __future__ import annotations

import json
import re

from amaterasu.arsenal.config import EXTERNAL_ARSENAL, TOOL_CANDIDATES

_ROW_RE = re.compile(r'"([a-z0-9_.-]+)\|([a-z0-9_-]+)\|([^|]*)\|([^"]*)"')

_PASSIVE = {"recon", "probe", "crawl", "param", "js", "osint", "filter", "scope", "oob"}
_EXPLOIT = {"exploit"}

# cbb tools that actually run against a target (scanners/orchestrators), not helpers.
_CBB_RUNNERS = [
    "recon_engine.sh", "vuln_scanner.sh", "cve_scan.sh", "takeover_scanner.sh",
    "secrets_hunter.sh", "cicd_scanner.sh", "cloud_recon.sh", "param_discovery.sh",
    "bypass_403.sh", "osint_employees.sh", "spray_orchestrator.sh", "scope_aggregator.sh",
    "h1_idor_scanner.py", "h1_oauth_tester.py", "h1_race.py", "zero_day_fuzzer.py",
    "multipart_mutator.py", "waf_encoder.py",
]
_SCRIPT_RUNNERS = [
    "recon_pipeline.py", "wide_scope_recon.sh", "subdomain_monitor.py", "cluster_hunt.sh",
]


def infer_safety(category: str) -> str:
    if category in _EXPLOIT:
        return "exploit"
    if category in _PASSIVE:
        return "passive"
    return "active"


def parse_external_arsenal(text: str) -> list[dict]:
    rows = []
    for name, category, hint, url in _ROW_RE.findall(text):
        rows.append({
            "name": name, "category": category, "engine": "kali",
            "install_hint": hint, "upstream": url,
            "safety": infer_safety(category), "keep": None, "reason": "",
        })
    return rows


def _runner_entry(filename: str, root: str, safety: str) -> dict:
    return {
        "name": filename.rsplit(".", 1)[0].replace("_", "-"),
        "category": "cbb", "engine": "cbb-script", "install_hint": "",
        "upstream": f"{root}/{filename}", "safety": safety,
        "keep": None, "reason": "",
    }


def build_candidates(arsenal_text: str) -> list[dict]:
    cands = parse_external_arsenal(arsenal_text)
    cands += [_runner_entry(f, "claude-bug-bounty/tools", "active") for f in _CBB_RUNNERS]
    cands += [_runner_entry(f, "scripts", "passive") for f in _SCRIPT_RUNNERS]
    return cands


def main() -> None:
    text = EXTERNAL_ARSENAL.read_text(encoding="utf-8", errors="replace")
    cands = build_candidates(text)
    TOOL_CANDIDATES.write_text(json.dumps(cands, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(cands)} candidates -> {TOOL_CANDIDATES}")


if __name__ == "__main__":
    main()
