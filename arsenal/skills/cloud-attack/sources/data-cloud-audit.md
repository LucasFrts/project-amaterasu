---
name: "cloud-attack · data/cloud-audit"
capability_id: cloud-attack
doc_id: cloud-attack__data-cloud-audit
source_id: data/cloud-audit
vuln_class: ssrf
impact_tier: 1
tags: [ssrf, account-takeover]
---
# Metodologia de Audit Cloud

Metodologia canônica para caça de falhas cloud em bug bounty.

Fontes consolidadas:

- `/home/lucas/Downloads/cloud-methodology.md`
- `.cursor/rules/bug-bounty-toolkit.mdc`
- `bug-reaper-main/references/chaining.md`

## Objetivo

Encontrar exposições e misconfigs em cloud com impacto real em dados, identidade, autorização ou infraestrutura.

## Estratégia geral

Dois eixos obrigatórios:

1. **Infraestrutura cloud**: recursos públicos indevidos e permissões excessivas.
2. **Aplicação consumindo cloud**: integrações inseguras e abuso via app (especialmente SSRF e secrets leakage).

## Fase 1 — Descoberta de superfície cloud

### 1.1 OSINT multi-cloud

- `cloud_enum`
- scraping de páginas/JS (`CloudScraper` + mineração manual)
- AADInternals outsider recon (ecossistema Microsoft/Azure)

### 1.2 DNS/CNAME mapping

Buscar CNAME para:

- `amazonaws.com`
- `digitaloceanspaces.com`
- `windows.net`
- `storage.googleapis.com`
- `aliyuncs.com`

Esses padrões revelam buckets/storage/apps geridos e possíveis ativos esquecidos.

### 1.3 Código e repositórios

- GitHub da org + contas pessoais de colaboradores
- dorks por domínio + segredo (`token`, `secret`, `password`, `AKIA`)
- ferramentas: `github-users.py`, `Github_Brute-Dork`, `gitGraber`

Validação de credenciais:

- `keyhacks`, `keyhacks.sh`, `dora`

Regra: sem prova de permissão real, não promover finding.

## Fase 2 — Avaliação de misconfig de infraestrutura

Para cada recurso encontrado:

1. classificar o serviço
2. listar misconfigs típicas
3. testar exposição e excesso de privilégio

Referências úteis:

- HackTricks Cloud
- Hacking The Cloud
- OWASP Cloud Top 10
- PwnedLabs

## Fase 3 — Auditoria App -> Cloud

Durante uso da aplicação:

- mapear requests para endpoints cloud
- entender como o serviço cloud é consumido
- testar padrões comuns de abuso:
  - fetch server-side com URL controlável (SSRF)
  - upload para storage sem validação adequada
  - credenciais temporárias expostas
  - APIs cloud com escopo excessivo

## Fase 4 — Cadeias de impacto (cloud chains)

Priorizar chains com payout alto:

- SSRF -> IMDS -> credenciais IAM -> abuso de conta cloud
- bucket listing -> JS mining -> segredo OAuth -> chain de ATO
- debug/env leak -> credencial cloud -> lateral movement

Base de chaining: `bug-reaper-main/references/chaining.md`.

## Cobertura automatizada recomendada

Em ativos vivos, incluir templates cloud no Nuclei:

```bash
nuclei -l live.txt -t cloud/enum/ -severity medium,high,critical
```

Cobertura típica:

- buckets públicos
- endpoints cloud expostos
- misconfigs conhecidas por assinatura

## Evidência mínima para reportar

Promover finding cloud somente com:

1. ownership do recurso validado
2. prova de acesso indevido ou privilégio excessivo
3. impacto prático (dados, credenciais, execução, pivô)
4. request/response ou evidência OOB reproduzível

Evitar reportar configuração "estranha" sem exploração.

## Execução padrão no workspace

Preferência operacional:

```bash
cd tooling/bugbounty-docker && ./run.sh <comando>
```

Comandos comuns:

- `./run.sh bb-recon target.com`
- `./run.sh subfinder -d target.com -all -recursive`
- `./run.sh nuclei -l live.txt -t cloud/enum/ -severity medium,high,critical`

## Entregáveis mínimos

- inventário cloud por provedor
- matriz de risco por recurso (exposição/permissão/impacto)
- evidências técnicas com reprodutibilidade
- shortlist de chains cloud para fase de audit manual
