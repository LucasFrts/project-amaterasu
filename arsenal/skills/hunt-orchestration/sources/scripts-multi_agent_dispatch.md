---
name: "hunt-orchestration · scripts/multi_agent_dispatch"
capability_id: hunt-orchestration
doc_id: hunt-orchestration__scripts-multi_agent_dispatch
source_id: scripts/multi_agent_dispatch
vuln_class: null
impact_tier: 3
tags: []
---
#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Uso:
  ./scripts/multi_agent_dispatch.sh <programa> recon
  ./scripts/multi_agent_dispatch.sh <programa> audit
  ./scripts/multi_agent_dispatch.sh <programa> cluster <bugA-id>

Descrição:
  Prepara diretórios/artefatos e imprime prompts recomendados para subagentes.
  A execução de subagentes é feita pelo agente coordenador (Task/Subagent tool).
EOF
}

if [[ $# -lt 2 ]]; then
  usage
  exit 1
fi

PROGRAM="$1"
MODE="$2"
BUGA_ID="${3:-}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROGRAM_DIR="${ROOT_DIR}/${PROGRAM}"

if [[ ! -d "${PROGRAM_DIR}" ]]; then
  echo "[!] Programa não encontrado: ${PROGRAM_DIR}"
  echo "    Cria com: ./scripts/new-program.sh ${PROGRAM}"
  exit 1
fi

mkdir -p "${PROGRAM_DIR}/recon/apex" "${PROGRAM_DIR}/recon/cloud" "${PROGRAM_DIR}/recon/secrets"
mkdir -p "${PROGRAM_DIR}/audit" "${PROGRAM_DIR}/cluster"

case "${MODE}" in
  recon)
    cat <<EOF
=== PLAYBOOK: Wide-Scope Recon Fan-out ===

1) Executa base determinística:
   ./scripts/wide_scope_recon.sh ${PROGRAM}

2) Subagentes recomendados (paralelo):

[ApexAgent]
Objetivo: descobrir apex domains e ownership signals
Saída: ${PROGRAM}/recon/apex.md

[SurfaceAgent]
Objetivo: consolidar subdomains, live hosts, endpoints e JS mining
Saída: ${PROGRAM}/recon/surface.md

[CloudAgent]
Objetivo: mapear assets cloud e riscos de exposição
Saída: ${PROGRAM}/recon/cloud.md

[SecretsAgent]
Objetivo: hunting de segredos em GitHub/GitLab + validação inicial de impacto
Saída: ${PROGRAM}/recon/secrets.md

Prompt base recomendado:
Contexto:
- Programa: ${PROGRAM}
- Modo: recon fan-out
- Não escrever em CONTEXT/HISTORY/ATTEMPTS diretamente
- Escrever apenas no arquivo designado

Entrega:
- achados confirmados
- hipóteses para próxima rotação
- próximos passos priorizados
EOF
    ;;

  audit)
    cat <<EOF
=== PLAYBOOK: Parallel Audit por classe ===

Subagentes recomendados (2-3):

[LogicAgent]
Referência: data/methodology/logic-audit.md
Saída: ${PROGRAM}/audit/logic-findings.md

[InjectionAgent]
Referência: data/methodology/injection-audit.md
Saída: ${PROGRAM}/audit/injection-findings.md

[CloudChainAgent] (opcional)
Referência: data/methodology/cloud-audit.md
Saída: ${PROGRAM}/audit/cloud-findings.md

Regra:
- cada subagente time-box de 20 min por hipótese principal
- coordinator consolida em ATTEMPTS/IDEAS/CONTEXT no final
EOF
    ;;

  cluster)
    if [[ -z "${BUGA_ID}" ]]; then
      echo "[!] Em modo cluster, informa <bugA-id>"
      exit 1
    fi
    cat <<EOF
=== PLAYBOOK: Cluster Hunt A->B ===

Bug A: ${BUGA_ID}

[SiblingAgent]
Objetivo: testar siblings do endpoint/controller de A
Saída: ${PROGRAM}/cluster/siblings.md

[ChainAgent]
Objetivo: testar cadeias A+B e A+B+C
Saída: ${PROGRAM}/cluster/chains.md

Pré-helper:
  ./scripts/cluster_hunt.sh <endpoint> <classe-vuln> ${PROGRAM}
EOF
    ;;

  *)
    echo "[!] Modo inválido: ${MODE}"
    usage
    exit 1
    ;;
esac

echo
echo "[+] Dispatch guide pronto."
