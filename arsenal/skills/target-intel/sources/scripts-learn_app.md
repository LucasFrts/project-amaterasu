---
name: "target-intel · scripts/learn_app"
capability_id: target-intel
doc_id: target-intel__scripts-learn_app
source_id: scripts/learn_app
vuln_class: null
impact_tier: 2
tags: [idor]
---
#!/usr/bin/env python3
"""
learn_app.py

Automação parcial do "Learn The App":
- lê artefatos de recon do programa
- extrai sinais de stack/framework/auth/session
- gera <programa>/LEARN.md
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path


def read_text(path: Path) -> str:
    if not path.exists():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def detect_backend_stack(httpx_text: str) -> list[str]:
    hits: list[str] = []
    mapping = {
        "express": "Node.js / Express",
        "node": "Node.js",
        "php": "PHP",
        "laravel": "PHP / Laravel",
        "django": "Python / Django",
        "flask": "Python / Flask",
        "fastapi": "Python / FastAPI",
        "spring": "Java / Spring",
        "asp.net": ".NET / ASP.NET",
    }
    lower = httpx_text.lower()
    for token, label in mapping.items():
        if token in lower and label not in hits:
            hits.append(label)
    return hits


def detect_frontend_framework(js_text: str) -> list[str]:
    hits: list[str] = []
    checks = [
        ("__NEXT_DATA__", "Next.js"),
        ("window.__NUXT__", "Nuxt.js"),
        ("data-reactroot", "React"),
        ("ng-version", "Angular"),
        ("vue", "Vue"),
    ]
    for token, label in checks:
        if token in js_text and label not in hits:
            hits.append(label)
    return hits


def detect_auth_patterns(text: str) -> list[str]:
    hits: list[str] = []
    patterns = [
        (r"/oauth/authorize|/oauth/token|client_id=", "OAuth/OIDC"),
        (r"SAMLRequest=|/saml", "SSO/SAML"),
        (r"Authorization:\s*Bearer|access_token|jwt", "JWT/Bearer"),
        (r"/login|/signin|password", "Username/Password"),
    ]
    for pattern, label in patterns:
        if re.search(pattern, text, re.IGNORECASE) and label not in hits:
            hits.append(label)
    return hits


def detect_session_type(text: str) -> str:
    lower = text.lower()
    if "set-cookie" not in lower and "localstorage" in lower:
        return "localStorage/sessionStorage"
    if "set-cookie" in lower:
        if "jwt" in lower or "eyj" in lower:
            return "Cookie com JWT"
        if "httponly" in lower and "samesite" in lower:
            return "Cookie opaco com flags de segurança"
        return "Cookie (tipo não conclusivo)"
    return "Não identificado"


def count_lines(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for _ in path.open(encoding="utf-8", errors="ignore"))


def build_learn_md(program: str, program_dir: Path) -> str:
    recon_dir = program_dir / "recon"
    httpx_file = recon_dir / "httpx-live.txt"
    endpoints_file = recon_dir / "endpoints.txt"
    js_mining_file = program_dir / "JS-MINING.md"

    httpx_text = read_text(httpx_file)
    endpoints_text = read_text(endpoints_file)
    js_text = read_text(js_mining_file) + "\n" + endpoints_text
    combined = "\n".join([httpx_text, endpoints_text, js_text])

    backend = detect_backend_stack(httpx_text)
    frontend = detect_frontend_framework(js_text)
    auth = detect_auth_patterns(combined)
    session = detect_session_type(combined)

    backend_md = ", ".join(backend) if backend else "Não identificado"
    frontend_md = ", ".join(frontend) if frontend else "Não identificado"
    auth_md = ", ".join(auth) if auth else "Não identificado"

    return f"""# LEARN — {program}

Resumo automático (baseado em artefatos de recon). Não substitui análise manual.

## Inventário

- Hosts vivos (`recon/httpx-live.txt`): {count_lines(httpx_file)}
- Endpoints (`recon/endpoints.txt`): {count_lines(endpoints_file)}
- JS mining disponível: {"sim" if js_mining_file.exists() else "não"}

## Architecture Profile

| Categoria | Resultado |
|---|---|
| Backend (sinal) | {backend_md} |
| Frontend (sinal) | {frontend_md} |
| Auth patterns | {auth_md} |
| Session token type | {session} |

## Próximos passos sugeridos

1. Confirmar stack manualmente em requests críticos.
2. Mapear mecanismos sensíveis (reset, OAuth/SSO, billing, admin).
3. Rodar 2-account IDOR em endpoints de maior valor.
4. Atualizar `CONTEXT.md` com foco do ciclo atual.
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate <program>/LEARN.md from recon outputs")
    parser.add_argument("program", help="Nome da pasta do programa")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    program_dir = root / args.program
    if not program_dir.is_dir():
        print(f"[!] Programa não encontrado: {program_dir}")
        return 1

    output = program_dir / "LEARN.md"
    output.write_text(build_learn_md(args.program, program_dir), encoding="utf-8")
    print(f"[+] Arquivo gerado: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
