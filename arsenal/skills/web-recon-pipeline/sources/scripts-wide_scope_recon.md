---
name: "web-recon-pipeline · scripts/wide_scope_recon"
capability_id: web-recon-pipeline
doc_id: web-recon-pipeline__scripts-wide_scope_recon
source_id: scripts/wide_scope_recon
vuln_class: null
impact_tier: 2
tags: []
---
#!/usr/bin/env bash
set -euo pipefail

# Wide-scope recon helper for multi-agent playbook.
# Runs deterministic recon steps and writes structured outputs.

usage() {
  echo "Uso: $0 <programa> [dominio]"
  echo "Exemplo: $0 coinbase coinbase.com"
}

if [[ $# -lt 1 ]]; then
  usage
  exit 1
fi

PROGRAM="$1"
DOMAIN="${2:-}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROGRAM_DIR="${ROOT_DIR}/${PROGRAM}"
RECON_DIR="${PROGRAM_DIR}/recon"
MONITOR_TARGETS="${RECON_DIR}/monitor/targets.txt"

if [[ ! -d "${PROGRAM_DIR}" ]]; then
  echo "[!] Programa não encontrado: ${PROGRAM_DIR}"
  echo "    Cria com: ./scripts/new-program.sh ${PROGRAM}"
  exit 1
fi

if [[ -z "${DOMAIN}" ]]; then
  if [[ -f "${MONITOR_TARGETS}" ]]; then
    DOMAIN="$(awk 'NF && $1 !~ /^#/{print $1; exit}' "${MONITOR_TARGETS}")"
  fi
fi

if [[ -z "${DOMAIN}" ]]; then
  echo "[!] Domínio não informado e não encontrado em ${MONITOR_TARGETS}"
  echo "    Fornece como 2o argumento."
  exit 1
fi

mkdir -p "${RECON_DIR}/monitor" "${RECON_DIR}/apex" "${RECON_DIR}/cloud" "${RECON_DIR}/secrets"

echo "[*] Programa: ${PROGRAM}"
echo "[*] Domínio: ${DOMAIN}"
echo "[*] Saída: ${RECON_DIR}"

DOCKER_RUNNER="${ROOT_DIR}/tooling/bugbounty-docker/run.sh"
if [[ ! -x "${DOCKER_RUNNER}" ]]; then
  echo "[!] runner Docker não encontrado em ${DOCKER_RUNNER}"
  exit 1
fi

# Mesmas variáveis que run.sh usa (para decidir passos opcionais antes de Docker)
BB_ENV="${ROOT_DIR}/tooling/bugbounty-docker/.env"
if [[ -f "${BB_ENV}" ]]; then
  set -a
  # shellcheck source=/dev/null
  source "${BB_ENV}"
  set +a
fi

tmp_subs="${RECON_DIR}/subdomains.tmp.txt"
crt_out="${RECON_DIR}/crt-subdomains.txt"
subs_out="${RECON_DIR}/subdomains.txt"
resolved_out="${RECON_DIR}/resolved.txt"
live_out="${RECON_DIR}/httpx-live.txt"
endpoints_out="${RECON_DIR}/endpoints.txt"
js_bundles_out="${RECON_DIR}/js-bundles.txt"
cloud_enum_out="${RECON_DIR}/cloud-enum.txt"

echo "[1/6] Subdomain enum (subfinder + chaos + crt.sh)"
"${DOCKER_RUNNER}" subfinder -d "${DOMAIN}" -silent | sort -u > "${tmp_subs}" || true
if [[ -n "${PDCP_API_KEY:-}" ]] || [[ -n "${CHAOS_API_KEY:-}" ]]; then
  "${DOCKER_RUNNER}" chaos -d "${DOMAIN}" -silent >> "${tmp_subs}" || true
else
  echo "[i] chaos omitido: define PDCP_API_KEY (ou CHAOS_API_KEY) em tooling/bugbounty-docker/.env — ver .env.example"
fi
curl -fsSL "https://crt.sh/?q=%25.${DOMAIN}&output=json" \
  | sed -n 's/.*"name_value":"\([^"]*\)".*/\1/p' \
  | tr '\\n' '\n' \
  | sed 's/\*\.//g' \
  | sort -u > "${crt_out}" || true
cat "${tmp_subs}" "${crt_out}" 2>/dev/null | sed '/^$/d' | sort -u > "${subs_out}"
rm -f "${tmp_subs}"

echo "[2/6] Resolve (dnsx)"
"${DOCKER_RUNNER}" dnsx -l "/workspace/${PROGRAM}/recon/subdomains.txt" -a -silent > "${resolved_out}" || true

echo "[3/6] Live probe (httpx)"
"${DOCKER_RUNNER}" httpx -l "/workspace/${PROGRAM}/recon/resolved.txt" \
  -title -tech-detect -status-code -silent > "${live_out}" || true

echo "[4/6] Crawl + JS mining (katana)"
"${DOCKER_RUNNER}" katana -list "/workspace/${PROGRAM}/recon/httpx-live.txt" -jc -silent > "${endpoints_out}" || true
rg '\.js(\?|$)' "${endpoints_out}" -o > "${js_bundles_out}" || true

echo "[5/6] Cloud enum (opcional)"
if "${DOCKER_RUNNER}" cloud_enum -k "${DOMAIN}" > "${cloud_enum_out}" 2>/dev/null; then
  echo "[+] cloud_enum executado com sucesso"
else
  echo "[i] cloud_enum indisponível no container ou sem output"
  : > "${cloud_enum_out}"
fi

echo "[6/6] Summary"
echo "subdomains: $(wc -l < "${subs_out}" 2>/dev/null || echo 0)"
echo "resolved  : $(wc -l < "${resolved_out}" 2>/dev/null || echo 0)"
echo "live      : $(wc -l < "${live_out}" 2>/dev/null || echo 0)"
echo "endpoints : $(wc -l < "${endpoints_out}" 2>/dev/null || echo 0)"
echo "js bundles: $(wc -l < "${js_bundles_out}" 2>/dev/null || echo 0)"
echo
echo "[+] Recon determinística concluída. Usa scripts/multi_agent_dispatch.sh para gerar prompts de fan-out."
