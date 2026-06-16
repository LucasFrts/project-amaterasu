---
name: "web-recon-pipeline · scripts/recon_pipeline"
capability_id: web-recon-pipeline
doc_id: web-recon-pipeline__scripts-recon_pipeline
source_id: scripts/recon_pipeline
vuln_class: null
impact_tier: 2
tags: []
---
#!/usr/bin/env python3
"""
Recon Pipeline — orquestrador Python para a pipeline de recon completa.

Alternativa ao `bb-recon` (zsh function do tooling/bugbounty-docker/.zshrc).
Útil quando docker não está disponível ou queres execução com mais flags / paralelismo.

Pipeline:
  [1] subfinder + (opcional) chaos    → subdomains
  [2] dnsx                             → resolved
  [3] httpx (title, tech, sc)          → live hosts
  [4] katana (-jc)                     → endpoints + JS bundles
  [5] gau (history)                    → URLs históricas
  [6] nuclei (medium+)                 → vulnerability scan

Uso:
    python3 scripts/recon_pipeline.py --domain target.com
    python3 scripts/recon_pipeline.py --program <programa>      # usa <programa>/recon/
    python3 scripts/recon_pipeline.py --domain target.com --skip nuclei
    python3 scripts/recon_pipeline.py --domain target.com --rate-limit 50

Output: <out>/subdomains.txt, resolved.txt, httpx-live.txt, endpoints.txt, urls.txt, nuclei-findings.txt
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path


PIPELINE_STAGES = ["subfinder", "dnsx", "httpx", "katana", "gau", "nuclei"]


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def log(msg: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", file=sys.stderr, flush=True)


def run(cmd: list[str], stdin: str | None = None, output_file: Path | None = None,
        timeout: int = 1800) -> int:
    log(f"$ {' '.join(cmd)}" + (f"  > {output_file}" if output_file else ""))
    try:
        if output_file:
            with open(output_file, "w") as fh:
                proc = subprocess.run(cmd, input=stdin, stdout=fh, stderr=subprocess.PIPE,
                                       text=True, timeout=timeout)
        else:
            proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        if proc.returncode != 0 and proc.stderr:
            log(f"[!] stderr: {proc.stderr.strip()[:300]}")
        return proc.returncode
    except subprocess.TimeoutExpired:
        log(f"[!] TIMEOUT após {timeout}s — pulando")
        return 124
    except FileNotFoundError as e:
        log(f"[!] Ferramenta não encontrada: {e}")
        return 127


def merge_files(files: list[Path], dest: Path) -> int:
    """Merge sorted unique linha de N arquivos em dest."""
    seen: set[str] = set()
    for f in files:
        if not f.exists():
            continue
        with open(f) as fh:
            for ln in fh:
                ln = ln.strip()
                if ln:
                    seen.add(ln)
    with open(dest, "w") as fh:
        fh.write("\n".join(sorted(seen)) + "\n")
    return len(seen)


def stage_subfinder(domain: str, out: Path, all_sources: bool) -> Path:
    if not have("subfinder"):
        log("[!] subfinder ausente — pulando")
        return out / "subdomains.txt"
    cmd = ["subfinder", "-d", domain, "-silent"]
    if all_sources:
        cmd += ["-all", "-recursive"]
    target = out / "subdomains.txt"
    run(cmd, output_file=target)
    log(f"[+] subdomains: {sum(1 for _ in open(target)) if target.exists() else 0}")
    return target


def stage_chaos_merge(domain: str, out: Path, subdomains_file: Path) -> None:
    """Se chaos disponível, append ao subdomains.txt."""
    if not have("chaos"):
        return
    chaos_out = out / ".chaos.tmp.txt"
    run(["chaos", "-d", domain, "-silent"], output_file=chaos_out)
    if chaos_out.exists():
        merge_files([subdomains_file, chaos_out], subdomains_file)
        chaos_out.unlink(missing_ok=True)


def stage_dnsx(subdomains: Path, out: Path) -> Path:
    if not have("dnsx"):
        log("[!] dnsx ausente — usando subdomains diretamente como resolved")
        target = out / "resolved.txt"
        if subdomains.exists():
            shutil.copy(subdomains, target)
        return target
    if not subdomains.exists() or subdomains.stat().st_size == 0:
        log("[!] sem subdomains — pulando dnsx")
        return out / "resolved.txt"
    target = out / "resolved.txt"
    with open(subdomains) as fh:
        run(["dnsx", "-a", "-silent"], stdin=fh.read(), output_file=target)
    log(f"[+] resolved: {sum(1 for _ in open(target)) if target.exists() else 0}")
    return target


def stage_httpx(resolved: Path, out: Path, rate_limit: int) -> Path:
    if not have("httpx") or not resolved.exists():
        log("[!] httpx ausente ou nada resolvido — pulando")
        return out / "httpx-live.txt"
    target = out / "httpx-live.txt"
    cmd = [
        "httpx", "-l", str(resolved), "-silent",
        "-title", "-tech-detect", "-status-code",
        "-rate-limit", str(rate_limit),
        "-follow-redirects",
    ]
    run(cmd, output_file=target)
    log(f"[+] httpx live: {sum(1 for _ in open(target)) if target.exists() else 0}")
    return target


def stage_katana(httpx_file: Path, out: Path, rate_limit: int) -> Path:
    if not have("katana") or not httpx_file.exists():
        log("[!] katana ausente — pulando")
        return out / "endpoints.txt"
    target = out / "endpoints.txt"
    # Extrai apenas as URLs do output do httpx (primeira coluna)
    urls_only = out / ".katana_input.txt"
    with open(httpx_file) as fh, open(urls_only, "w") as out_fh:
        for ln in fh:
            ln = ln.strip().split(" ")[0]
            if ln.startswith("http"):
                out_fh.write(ln + "\n")
    cmd = ["katana", "-list", str(urls_only), "-jc", "-silent",
           "-rate-limit", str(rate_limit), "-d", "3"]
    run(cmd, output_file=target)
    urls_only.unlink(missing_ok=True)
    log(f"[+] endpoints: {sum(1 for _ in open(target)) if target.exists() else 0}")
    return target


def stage_gau(domain: str, out: Path) -> Path:
    if not have("gau") and not have("getallurls"):
        log("[!] gau ausente — pulando")
        return out / "urls.txt"
    target = out / "urls.txt"
    bin_ = "gau" if have("gau") else "getallurls"
    run([bin_, "--subs", domain], output_file=target)
    log(f"[+] urls (gau): {sum(1 for _ in open(target)) if target.exists() else 0}")
    return target


def stage_nuclei(httpx_file: Path, out: Path, rate_limit: int, severity: str) -> Path:
    if not have("nuclei") or not httpx_file.exists():
        log("[!] nuclei ausente — pulando")
        return out / "nuclei-findings.txt"
    target = out / "nuclei-findings.txt"
    cmd = [
        "nuclei", "-l", str(httpx_file), "-silent",
        "-severity", severity,
        "-rate-limit", str(rate_limit),
        "-stats-interval", "30",
    ]
    run(cmd, output_file=target, timeout=3600)
    log(f"[+] nuclei findings: {sum(1 for _ in open(target)) if target.exists() else 0}")
    return target


# ── Entry points ────────────────────────────────────────────────────────────


def resolve_program_dir(program: str) -> Path:
    here = Path(__file__).resolve().parent.parent
    return here / program


def discover_program_domain(program_dir: Path) -> str | None:
    """Tenta achar o domínio principal do programa."""
    targets_txt = program_dir / "recon" / "monitor" / "targets.txt"
    if targets_txt.exists():
        for ln in open(targets_txt):
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                return ln
    scope_md = program_dir / "00-scope.md"
    if scope_md.exists():
        import re
        m = re.search(r"`?\*?\.?([a-z0-9][a-z0-9.\-]*\.[a-z]{2,})`?", scope_md.read_text(), re.IGNORECASE)
        if m:
            return m.group(1)
    return None


def run_pipeline(domain: str, out_dir: Path, skip: list[str],
                 rate_limit: int, all_sources: bool, severity: str) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    log(f"=== Recon pipeline started for {domain} -> {out_dir} ===")
    t0 = time.time()

    if "subfinder" not in skip:
        subs = stage_subfinder(domain, out_dir, all_sources)
        if all_sources and "chaos" not in skip:
            stage_chaos_merge(domain, out_dir, subs)
    else:
        subs = out_dir / "subdomains.txt"

    resolved = stage_dnsx(subs, out_dir) if "dnsx" not in skip else out_dir / "resolved.txt"
    httpx = stage_httpx(resolved, out_dir, rate_limit) if "httpx" not in skip else out_dir / "httpx-live.txt"

    if "katana" not in skip:
        stage_katana(httpx, out_dir, rate_limit)
    if "gau" not in skip:
        stage_gau(domain, out_dir)
    if "nuclei" not in skip:
        stage_nuclei(httpx, out_dir, rate_limit, severity)

    elapsed = int(time.time() - t0)
    log(f"=== DONE in {elapsed}s ===")
    log(f"=== Output dir: {out_dir} ===")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--domain", help="Domínio alvo (modo direto)")
    g.add_argument("--program", help="Nome do programa (pasta) — usa <programa>/recon/")

    ap.add_argument("--out", help="Output dir (modo --domain). Default: recon-<domain>/")
    ap.add_argument("--skip", default="", help="Stages a pular (CSV). Ex: --skip nuclei,gau")
    ap.add_argument("--rate-limit", type=int, default=150, help="Req/sec (default: 150)")
    ap.add_argument("--all", action="store_true", help="subfinder -all -recursive (mais lento, mais coverage)")
    ap.add_argument("--severity", default="medium,high,critical",
                    help="Nuclei severity (default: medium,high,critical)")
    args = ap.parse_args()

    skip_list = [s.strip().lower() for s in args.skip.split(",") if s.strip()]
    invalid = [s for s in skip_list if s not in PIPELINE_STAGES + ["chaos"]]
    if invalid:
        print(f"[!] Stages inválidas em --skip: {invalid}. Válidas: {PIPELINE_STAGES + ['chaos']}",
              file=sys.stderr)
        return 1

    if args.domain:
        out = Path(args.out) if args.out else Path(f"recon-{args.domain}")
        return run_pipeline(args.domain, out, skip_list, args.rate_limit, args.all, args.severity)

    # --program
    program_dir = resolve_program_dir(args.program)
    if not program_dir.is_dir():
        print(f"[!] Programa não encontrado: {program_dir}", file=sys.stderr)
        return 1
    domain = discover_program_domain(program_dir)
    if not domain:
        print(f"[!] Não consegui achar domínio em {program_dir}. "
              f"Adiciona em {program_dir}/recon/monitor/targets.txt", file=sys.stderr)
        return 1
    out = program_dir / "recon"
    return run_pipeline(domain, out, skip_list, args.rate_limit, args.all, args.severity)


if __name__ == "__main__":
    sys.exit(main())
