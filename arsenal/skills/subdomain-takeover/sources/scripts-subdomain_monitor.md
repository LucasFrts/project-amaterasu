---
name: "subdomain-takeover · scripts/subdomain_monitor"
capability_id: subdomain-takeover
doc_id: subdomain-takeover__scripts-subdomain_monitor
source_id: scripts/subdomain_monitor
vuln_class: null
impact_tier: 2
tags: []
---
#!/usr/bin/env python3
"""
Subdomain Monitor — detecta subdomínios novos vs baseline para cron daily.

Casa diretamente com `hunting-rules.mdc` Regra 12: NOVO == NÃO REVISTO.
Subdomínios novos = features/services novos com menor maturidade de segurança.

Uso:
    # Modo programa (recomendado)
    python3 subdomain_monitor.py <programa>
    # Lê <programa>/00-scope.md ou <programa>/program.txt para domínios alvo
    # Salva em <programa>/recon/monitor/

    # Modo domínio direto
    python3 subdomain_monitor.py --domain target.com [--out recon/]

    # Cron daily às 02:00:
    # 0 2 * * * cd /home/lucas/projects/bug-bounty && \
    #   python3 scripts/subdomain_monitor.py <programa> >> <programa>/recon/monitor/cron.log 2>&1

Saídas:
    <output_dir>/baseline.txt        — estado atual conhecido
    <output_dir>/new_<timestamp>.txt — novos subdomínios desta run (se houver)
    <output_dir>/removed_<ts>.txt    — removidos desta run (rare; pode indicar takeover risk)

Side-effect (modo programa):
    Append em <programa>/HISTORY.md quando novos subdomínios são encontrados.

Ferramentas: usa `subfinder` (preferido). Se ausente, tenta `amass enum -passive`. Sai se nenhum.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def run_subfinder(domain: str, timeout: int = 600) -> set[str]:
    cmd = ["subfinder", "-d", domain, "-silent", "-all"]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return {ln.strip() for ln in res.stdout.splitlines() if ln.strip() and "." in ln}


def run_amass(domain: str, timeout: int = 1200) -> set[str]:
    cmd = ["amass", "enum", "-passive", "-d", domain, "-silent"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return set()
    return {ln.strip() for ln in res.stdout.splitlines() if ln.strip() and "." in ln}


def discover_subdomains(domain: str) -> set[str]:
    """Run available enumeration tools and merge."""
    found: set[str] = set()
    if have("subfinder"):
        try:
            found |= run_subfinder(domain)
        except Exception as e:
            print(f"[!] subfinder error: {e}", file=sys.stderr)
    elif have("amass"):
        try:
            found |= run_amass(domain)
        except Exception as e:
            print(f"[!] amass error: {e}", file=sys.stderr)
    else:
        print("[!] Nem subfinder nem amass instalados. "
              "Use ./tooling/bugbounty-docker/run.sh subdomain_monitor.py ...", file=sys.stderr)
        sys.exit(2)
    return found


def load_set(filepath: Path) -> set[str]:
    if not filepath.exists():
        return set()
    with open(filepath) as fh:
        return {ln.strip() for ln in fh if ln.strip()}


def save_set(filepath: Path, items: set[str]) -> None:
    filepath.parent.mkdir(parents=True, exist_ok=True)
    with open(filepath, "w") as fh:
        fh.write("\n".join(sorted(items)) + "\n")


# ── Modo programa ──────────────────────────────────────────────────────────


SCOPE_DOMAIN_RE = re.compile(r"`?\*?\.?([a-z0-9][a-z0-9.\-]*\.[a-z]{2,})`?", re.IGNORECASE)


def discover_program_targets(program_dir: Path) -> list[str]:
    """Tenta achar domínios alvo do programa em ordem:
    1. <programa>/recon/monitor/targets.txt (manual override, 1 por linha)
    2. <programa>/00-scope.md (extrai *.foo.com / foo.com via regex)
    3. <programa>/program.txt (URL → domínio)
    """
    candidates: list[str] = []

    targets_txt = program_dir / "recon" / "monitor" / "targets.txt"
    if targets_txt.exists():
        with open(targets_txt) as fh:
            for ln in fh:
                ln = ln.strip()
                if ln and not ln.startswith("#"):
                    candidates.append(ln.lower())

    if not candidates:
        scope_md = program_dir / "00-scope.md"
        if scope_md.exists():
            text = scope_md.read_text()
            for m in SCOPE_DOMAIN_RE.finditer(text):
                candidates.append(m.group(1).lower())

    if not candidates:
        program_txt = program_dir / "program.txt"
        if program_txt.exists():
            url = program_txt.read_text().strip()
            m = re.search(r"https?://([^/]+)", url)
            if m:
                candidates.append(m.group(1).lower())

    # dedup preservando ordem
    seen, ordered = set(), []
    for d in candidates:
        if d not in seen and "." in d:
            seen.add(d)
            ordered.append(d)
    return ordered


def append_history(program_dir: Path, message: str) -> None:
    history = program_dir / "HISTORY.md"
    if not history.exists():
        return
    block = f"\n## {datetime.now().strftime('%Y-%m-%d %H:%M')} — Subdomain monitor\n\n{message}\n"
    with open(history, "a") as fh:
        fh.write(block)


def monitor_program(program_dir: Path) -> int:
    if not program_dir.is_dir():
        print(f"[!] Pasta de programa não existe: {program_dir}", file=sys.stderr)
        return 1

    targets = discover_program_targets(program_dir)
    if not targets:
        print(f"[!] Não consegui encontrar domínios em {program_dir}. "
              f"Cria {program_dir}/recon/monitor/targets.txt com um por linha.",
              file=sys.stderr)
        return 1

    monitor_dir = program_dir / "recon" / "monitor"
    monitor_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    summary_lines: list[str] = []

    for domain in targets:
        baseline_file = monitor_dir / f"{domain}_baseline.txt"
        previous = load_set(baseline_file)

        print(f"[*] Enumerando {domain}...", file=sys.stderr)
        current = discover_subdomains(domain)

        new = current - previous
        removed = previous - current

        if new:
            new_file = monitor_dir / f"new_{domain}_{timestamp}.txt"
            save_set(new_file, new)
            line = f"+ {domain}: **{len(new)} novos** (total tracked: {len(current)}). Arquivo: `{new_file.relative_to(program_dir)}`"
            print(line, file=sys.stderr)
            for s in sorted(new):
                print(f"    + {s}", file=sys.stderr)
            summary_lines.append(line)
        else:
            print(f"[-] {domain}: sem subdomínios novos (total tracked: {len(current)})", file=sys.stderr)

        if removed:
            removed_file = monitor_dir / f"removed_{domain}_{timestamp}.txt"
            save_set(removed_file, removed)
            print(f"[!] {domain}: {len(removed)} removidos (revisar — pode indicar takeover oportunidade)",
                  file=sys.stderr)
            summary_lines.append(f"! {domain}: {len(removed)} removidos. Arquivo: `{removed_file.relative_to(program_dir)}`")

        save_set(baseline_file, current)

    if summary_lines:
        append_history(program_dir, "\n".join(f"- {ln}" for ln in summary_lines))
        print(f"\n[+] HISTORY.md atualizado: {program_dir / 'HISTORY.md'}", file=sys.stderr)

    return 0


# ── Modo domínio direto ─────────────────────────────────────────────────────


def monitor_domain(domain: str, out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    baseline_file = out_dir / "baseline.txt"
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    previous = load_set(baseline_file)
    current = discover_subdomains(domain)

    new = current - previous
    removed = previous - current

    print(f"[*] Domain: {domain}", file=sys.stderr)
    print(f"[*] Total: {len(current)} (baseline tinha {len(previous)})", file=sys.stderr)

    if new:
        new_file = out_dir / f"new_{timestamp}.txt"
        save_set(new_file, new)
        print(f"\n[+] NOVOS: {len(new)} → {new_file}", file=sys.stderr)
        for s in sorted(new):
            print(s)
    else:
        print("[-] Nenhum subdomínio novo", file=sys.stderr)

    if removed:
        removed_file = out_dir / f"removed_{timestamp}.txt"
        save_set(removed_file, removed)
        print(f"[!] REMOVIDOS: {len(removed)} → {removed_file}", file=sys.stderr)

    save_set(baseline_file, current)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", help="Nome do programa (pasta) ou domínio (com --domain)")
    ap.add_argument("--domain", action="store_true", help="Trata <target> como domínio direto, não programa")
    ap.add_argument("--out", default="recon/monitor", help="Output dir (modo --domain). Default: recon/monitor")
    args = ap.parse_args()

    if not args.target:
        ap.print_help()
        return 1

    if args.domain:
        return monitor_domain(args.target, Path(args.out))

    repo_root = Path(__file__).resolve().parent.parent
    program_dir = repo_root / args.target
    return monitor_program(program_dir)


if __name__ == "__main__":
    sys.exit(main())
