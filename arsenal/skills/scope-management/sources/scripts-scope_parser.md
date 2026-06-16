---
name: "scope-management · scripts/scope_parser"
capability_id: scope-management
doc_id: scope-management__scripts-scope_parser
source_id: scripts/scope_parser
vuln_class: null
impact_tier: 3
tags: []
---
#!/usr/bin/env python3
"""
Scope Parser — extrai domínios de scope JSON (HackerOne / Bugcrowd / Intigriti).

Suporta:
  - HackerOne export JSON (formato `relationships.structured_scopes`)
  - HackerOne array of structured_scopes
  - Bugcrowd target list JSON
  - Texto simples (uma URL/domínio por linha)

Uso:
    python3 scope_parser.py <scope_file>
    python3 scope_parser.py scope.json > domains.txt
    python3 scope_parser.py scope.json | subfinder -dL -
    python3 scope_parser.py --include-wildcards scope.json | dnsx -silent

Saída: STDOUT — domínios limpos, um por linha. Logs em STDERR.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


URL_PROTO_RE = re.compile(r"^https?://", re.IGNORECASE)


def clean_domain(asset: str, include_wildcards: bool = False) -> str:
    """Normaliza asset_identifier para um hostname utilizável.

    - remove protocolo
    - remove path/query/fragment
    - remove porta
    - opcional: mantém '*.' (para subfinder/dnsx wildcards)
    """
    asset = (asset or "").strip()
    asset = URL_PROTO_RE.sub("", asset)
    # remove path/query/fragment
    for sep in ("/", "?", "#"):
        if sep in asset:
            asset = asset.split(sep, 1)[0]
    # remove port
    if ":" in asset and not asset.startswith("["):  # ignora IPv6
        asset = asset.split(":", 1)[0]
    asset = asset.rstrip(".")
    if not include_wildcards and asset.startswith("*."):
        asset = asset[2:]
    return asset


def _attrs(item: dict) -> dict:
    """Pega o subdict de attributes (HackerOne/Intigriti normal) ou o próprio item."""
    if isinstance(item, dict) and "attributes" in item:
        return item.get("attributes") or {}
    return item if isinstance(item, dict) else {}


def parse_h1(data) -> list[str]:
    """HackerOne: array de structured_scopes ou objeto com relationships."""
    out: list[str] = []

    def _process(items):
        for item in items or []:
            attrs = _attrs(item)
            asset = attrs.get("asset_identifier") or attrs.get("asset_type_id") or ""
            asset_type = attrs.get("asset_type", "")
            eligible = attrs.get("eligible_for_bounty", True)
            if asset_type in ("URL", "DOMAIN", "WILDCARD") and eligible:
                out.append(asset)

    if isinstance(data, list):
        _process(data)
    elif isinstance(data, dict):
        # Formato API: { data: [..] } ou { relationships: { structured_scopes: { data: [..] } } }
        rel = data.get("relationships", {})
        if isinstance(rel, dict):
            ss = rel.get("structured_scopes", {})
            if isinstance(ss, dict):
                _process(ss.get("data", []))
        if "data" in data and isinstance(data["data"], list):
            _process(data["data"])
        # Heurística: top-level scope arrays
        for key in ("scope", "in_scope", "structured_scopes"):
            if key in data and isinstance(data[key], list):
                _process(data[key])
    return out


def parse_bugcrowd(data) -> list[str]:
    """Bugcrowd: { targets: [{ name, category, in_scope }] } — formato comum em exports."""
    out: list[str] = []
    if not isinstance(data, dict):
        return out
    for item in data.get("targets", []) or []:
        if not isinstance(item, dict):
            continue
        if not item.get("in_scope", True):
            continue
        category = (item.get("category") or "").lower()
        if category in ("website", "api", "url", "domain"):
            asset = item.get("name") or item.get("uri") or ""
            if asset:
                out.append(asset)
    return out


def parse_text_file(filepath: str | Path) -> list[str]:
    """Texto simples — uma URL/domínio por linha. Comentários com #."""
    out: list[str] = []
    with open(filepath) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            out.append(line)
    return out


def detect_and_parse(filepath: str | Path) -> list[str]:
    """Auto-detecta formato e retorna lista RAW (antes de cleaning)."""
    p = Path(filepath)
    suffix = p.suffix.lower()
    if suffix == ".json":
        with open(p) as fh:
            try:
                data = json.load(fh)
            except json.JSONDecodeError as e:
                print(f"[!] JSON inválido em {p}: {e}", file=sys.stderr)
                sys.exit(2)
        # tenta H1 primeiro, depois bugcrowd, fallback
        for parser in (parse_h1, parse_bugcrowd):
            assets = parser(data)
            if assets:
                return assets
        print("[!] Nenhum scope reconhecido (tente formato HackerOne ou Bugcrowd)", file=sys.stderr)
        return []
    return parse_text_file(p)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scope_file", help="JSON (H1/Bugcrowd) ou texto plano (1 domínio por linha)")
    ap.add_argument("--include-wildcards", action="store_true",
                    help="Mantém prefixo '*.' nos domínios (útil para subfinder/dnsx)")
    ap.add_argument("--quiet", "-q", action="store_true", help="Não imprime contagem em stderr")
    args = ap.parse_args()

    if not Path(args.scope_file).exists():
        print(f"[!] File not found: {args.scope_file}", file=sys.stderr)
        return 1

    raw_assets = detect_and_parse(args.scope_file)
    domains = sorted({clean_domain(a, include_wildcards=args.include_wildcards) for a in raw_assets if a})
    domains = [d for d in domains if d]

    if not domains:
        print("[!] No domains parsed", file=sys.stderr)
        return 1

    if not args.quiet:
        print(f"# Parsed {len(domains)} in-scope domains", file=sys.stderr)
    for d in domains:
        print(d)
    return 0


if __name__ == "__main__":
    sys.exit(main())
