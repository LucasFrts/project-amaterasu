---
name: "hunt-orchestration · scripts/cluster_hunt"
capability_id: hunt-orchestration
doc_id: hunt-orchestration__scripts-cluster_hunt
source_id: scripts/cluster_hunt
vuln_class: null
impact_tier: 3
tags: [idor]
---
#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Uso:
  ./scripts/cluster_hunt.sh <endpoint> <classe-vuln> [programa]

Exemplo:
  ./scripts/cluster_hunt.sh /api/user/123/orders idor playtika

Saída:
  Lista de siblings candidatos para cluster hunting A->B.
EOF
}

if [[ $# -lt 2 ]]; then
  usage
  exit 1
fi

ENDPOINT="$1"
VULN_CLASS="$2"
PROGRAM="${3:-}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

OUT_FILE=""
if [[ -n "${PROGRAM}" ]]; then
  PROGRAM_DIR="${ROOT_DIR}/${PROGRAM}"
  if [[ ! -d "${PROGRAM_DIR}" ]]; then
    echo "[!] Programa não encontrado: ${PROGRAM_DIR}"
    exit 1
  fi
  mkdir -p "${PROGRAM_DIR}/cluster"
  OUT_FILE="${PROGRAM_DIR}/cluster/siblings-candidates.txt"
fi

base="$(echo "${ENDPOINT}" | sed -E 's/[0-9a-fA-F-]{2,}/\{id\}/g')"
prefix="${base%/*}"
leaf="${base##*/}"

declare -a suffixes=(
  "details"
  "profile"
  "settings"
  "export"
  "download"
  "share"
  "delete"
  "update"
  "permissions"
  "members"
  "admin"
  "internal"
)

declare -a methods=("GET" "POST" "PUT" "PATCH" "DELETE")

{
  echo "# Cluster candidates"
  echo "# endpoint-source: ${ENDPOINT}"
  echo "# vuln-class: ${VULN_CLASS}"
  echo
  echo "## Method variants"
  for m in "${methods[@]}"; do
    echo "${m} ${base}"
  done
  echo
  echo "## Path siblings"
  for s in "${suffixes[@]}"; do
    echo "GET ${prefix}/${s}"
    echo "POST ${prefix}/${s}"
  done
  echo
  echo "## Leaf-based siblings"
  for s in "${suffixes[@]}"; do
    echo "GET ${prefix}/${leaf}/${s}"
  done
} > /tmp/cluster_hunt_candidates.txt

if [[ -n "${OUT_FILE}" ]]; then
  cp /tmp/cluster_hunt_candidates.txt "${OUT_FILE}"
  echo "[+] Gerado: ${OUT_FILE}"
else
  cat /tmp/cluster_hunt_candidates.txt
fi

rm -f /tmp/cluster_hunt_candidates.txt
