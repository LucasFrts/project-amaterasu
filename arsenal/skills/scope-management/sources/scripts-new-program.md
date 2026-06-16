---
name: "scope-management · scripts/new-program"
capability_id: scope-management
doc_id: scope-management__scripts-new-program
source_id: scripts/new-program
vuln_class: null
impact_tier: 3
tags: []
---
#!/usr/bin/env bash
# new-program.sh — scaffold a new bug bounty program folder.
#
# Usage:
#   ./scripts/new-program.sh <program-name> [platform] [program-url]
#
# Examples:
#   ./scripts/new-program.sh acme
#   ./scripts/new-program.sh acme HackerOne https://hackerone.com/acme
#   ./scripts/new-program.sh digi Intigriti https://app.intigriti.com/programs/digi/digi-vdp/detail
#
# Creates:
#   <program>/
#     00-scope.md
#     CONTEXT.md
#     HISTORY.md
#     ATTEMPTS.md
#     JS-MINING.md
#     IDEAS.md
#     program.txt
#     recon/      (empty dir)
#     evidence/   (empty dir)

set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: $0 <program-name> [platform] [program-url]"
    echo ""
    echo "  program-name  : folder name (lowercase, no spaces)"
    echo "  platform      : HackerOne | Bugcrowd | Intigriti | YesWeHack | VDP | Direct (default: unknown)"
    echo "  program-url   : URL of the program page on the platform"
    exit 1
fi

PROGRAM="$1"
PLATFORM="${2:-unknown}"
URL="${3:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TPL_DIR="$ROOT_DIR/data/templates/program"
DEST_DIR="$ROOT_DIR/$PROGRAM"

if [ ! -d "$TPL_DIR" ]; then
    echo "[!] Template dir not found: $TPL_DIR"
    exit 1
fi

if [ -d "$DEST_DIR" ]; then
    echo "[!] Folder already exists: $DEST_DIR"
    echo "    Refusing to overwrite. Delete it manually first if intended."
    exit 1
fi

DATE="$(date +%Y-%m-%d)"
TIME="$(date +%H:%M)"

echo "[*] Creating program folder: $DEST_DIR"
mkdir -p "$DEST_DIR/recon" "$DEST_DIR/evidence"

# program.txt — plain URL for cross-tool reference
echo "$URL" > "$DEST_DIR/program.txt"

# Render templates with variable substitution
render_template() {
    local src="$1"
    local dst="$2"
    sed \
        -e "s|{{PROGRAM_NAME}}|$PROGRAM|g" \
        -e "s|{{PLATFORM}}|$PLATFORM|g" \
        -e "s|{{URL}}|$URL|g" \
        -e "s|{{DATE}}|$DATE|g" \
        -e "s|{{TIME}}|$TIME|g" \
        "$src" > "$dst"
}

render_template "$TPL_DIR/CONTEXT.template.md"   "$DEST_DIR/CONTEXT.md"
render_template "$TPL_DIR/HISTORY.template.md"   "$DEST_DIR/HISTORY.md"
render_template "$TPL_DIR/ATTEMPTS.template.md"  "$DEST_DIR/ATTEMPTS.md"
render_template "$TPL_DIR/JS-MINING.template.md" "$DEST_DIR/JS-MINING.md"
render_template "$TPL_DIR/IDEAS.template.md"     "$DEST_DIR/IDEAS.md"

# 00-scope.md — minimal scope skeleton (separate from CONTEXT for size)
cat > "$DEST_DIR/00-scope.md" <<EOF
# Scope — $PROGRAM

**Programa:** $PROGRAM
**Plataforma:** $PLATFORM
**URL do programa:** $URL
**Data de criação:** $DATE

---

## Assets In-Scope

| Asset | Tipo | Prioridade |
|---|---|---|
| \`*.target.com\` | Wildcard | Alta |

## Out-of-Scope

- _(adicionar exclusões explícitas)_

## Regras de Engajamento

| Regra | Valor |
|---|---|
| Email para registro | _(ex: @intigriti.me)_ |
| User-agent custom | _(requerido?)_ |
| Rate limit | _(ex: 10 req/sec)_ |
| Scanning automatizado | _(permitido / proibido)_ |
| Safe harbor | _(sim / não)_ |

## Bounty Table

| Severidade | Min | Max |
|---|---|---|
| Critical | | |
| High | | |
| Medium | | |
| Low | | |

## Classes de Bugs Excluídas

- _(ex: missing security headers)_
- _(ex: rate limit absent sem PoC)_
- _(ex: WordPress username disclosure)_

## Notas

_(observações específicas do programa, links para policy, special creds, etc.)_
EOF

echo "[+] Scaffold created:"
echo ""
echo "  $DEST_DIR/"
echo "  ├── 00-scope.md       (preencher scope detalhado)"
echo "  ├── CONTEXT.md        (estado vivo — atualizar a cada sessão)"
echo "  ├── HISTORY.md        (append-only log cronológico)"
echo "  ├── ATTEMPTS.md       (tabela de testes — antes de testar, grep aqui)"
echo "  ├── JS-MINING.md      (endpoints/secrets de bundles JS)"
echo "  ├── IDEAS.md          (backlog de hipóteses não testadas)"
echo "  ├── program.txt       ($URL)"
echo "  ├── recon/            (output de recon tools)"
echo "  └── evidence/         (screenshots, HARs, payloads)"
echo ""
echo "[*] Próximos passos:"
echo "    1. Edita $DEST_DIR/00-scope.md com scope detalhado"
echo "    2. cd tooling/bugbounty-docker && ./run.sh bb-recon <domain>"
echo "    3. Mover output de recon para $DEST_DIR/recon/"
echo "    4. Atualizar $DEST_DIR/CONTEXT.md com tech stack e crown jewels"
