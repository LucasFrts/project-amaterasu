---
name: "web-recon-pipeline · data/recon-deep"
capability_id: web-recon-pipeline
doc_id: web-recon-pipeline__data-recon-deep
source_id: data/recon-deep
vuln_class: null
impact_tier: 2
tags: [rce, ssrf, idor, auth-bypass, account-takeover]
---
# Metodologia de Recon (Deep)

Metodologia canônica de reconhecimento para bug bounty neste workspace.

Fontes consolidadas:

- `/home/lucas/Downloads/recon-methodology.md`
- `bug-reaper-main/references/recon.md`
- `.cursor/rules/orchestrator.mdc`
- `.cursor/rules/bug-bounty-toolkit.mdc`

## Objetivo

Maximizar descoberta de superfície de ataque útil e converter recon em vetores priorizados por impacto e payout.

## Modelo operacional: Ebb and Flow

Recon não é linear. Opera em ciclos curtos:

1. Recon até encontrar 3-5 vetores com sinal forte.
2. Teste rápido desses vetores (time-box).
3. Sem progresso, retorna para recon e expande superfície.
4. Repete.

Este ciclo reduz estagnação e aumenta descoberta de endpoints únicos.

## Definições de vetor

- **Injection Attack Vector**: combinação única de `verbo HTTP + domínio:porta + endpoint + ponto de injeção`.
- **Logic Attack Vector**: qualquer um destes sinais:
  - mecanismo excessivamente complexo
  - query de banco baseada em ID vindo do request
  - controle de acesso granular (RBAC/DAC/PBAC)
  - implementação improvisada ou inconsistente

## Fase 0 — Scope, regras e foco

Antes de qualquer teste ativo:

- confirmar in-scope e out-of-scope
- confirmar limites de automação/rate-limit
- mapear classes excluídas pelo programa
- priorizar crown jewels (`auth`, `billing`, `wallet`, `admin`, `PII`)

Para seleção de novos alvos, usar `data/docs/program-selection.md`.

## Fase 1 — Descoberta de apex domains (wide-open scope)

Entrada: nome da empresa.

Técnicas de alta cobertura:

- OSINT e scraping (Shodan, DNSDumpster, Reverse Whois, Amass intel)
- Google dorks (`site:`, `intitle:`, `intext:`)
- mineração de certificados em cloud IP ranges
- enumeração por ASN (infra on-prem)
- fusões e aquisições (novos domínios herdados)
- LinkedIn + GitHub (contas pessoais de engenheiros)
- correlação por trackers/favicons

Saída: lista de apex domains candidatos.

## Fase 2 — Apex -> subdomínios -> ativos vivos

### 2.1 Enumeração de subdomínios

- passivo: `subfinder`, `amass`, `assetfinder`, `crt.sh`, `gau`
- brute force: `shuffledns` com wordlists (CeWL opcional)
- link discovery com crawlers
- descoberta de recursos cloud via DNS/CNAME

### 2.2 Resolução e validação

- resolver com `dnsx`
- validar ownership (evitar third-party)
- testar acesso por IP direto quando útil (mudança de `Host`)
- porta scan apenas em IPs validados e permitidos (`naabu`/`masscan`)

### 2.3 Detecção de aplicações vivas

- `httpx` para status/title/tech/WAF
- consolidar lista única de ativos

Saída: URLs vivas para priorização.

## Fase 3 — Seleção de targets por ROI

Sinais fortes de alvo promissor:

- domínio/feature recém criada
- evidência de manutenção fraca (cert expirado/mismatch/self-signed)
- stack alinhada ao teu skillset
- dependências client-side desatualizadas (como sinal, não prova)
- screenshots com erro/debug/admin surface

Regra prática: escolher 2-3 alvos por ciclo.

## Fase 4 — Enumeração orientada a ataque

### 4.1 Vetores de injeção (4 datapoints)

Para cada endpoint, registrar:

1. endpoint/path
2. parâmetros (`query`, `body`, `path`)
3. verbos HTTP aceitos
4. headers/cookies relevantes

Ferramentas comuns:

- navegação manual + `katana`
- fuzz de endpoint (`ffuf`)
- hidden params (`arjun`, Param Miner)
- method tampering/manual replay
- fuzz de headers/cookies ocultos

### 4.2 Vetores de lógica

Mapear:

- mecanismos críticos (reset, OAuth/SSO, upload, checkout)
- modelos de controle (RBAC/DAC/PBAC)
- queries por ID controlável (IDOR/BOLA)
- storage client-side sensível (`localStorage`, `sessionStorage`, state/props)

Saída: shortlist de vetores com melhor relação risco/tempo.

## Fase 5 — JS Mining obrigatório

Antes de fuzzing pesado em SPA:

- extrair bundles com `katana -jc` ou `bb-recon`
- buscar:
  - endpoints ocultos (`/api/`, `/internal/`, `/admin/`, `/debug/`)
  - segredos/chaves (`api_key`, `AKIA`, `sk_live`, `AIza`, `ya29`)
  - scopes e permissões hardcoded
  - feature flags (`beta`, `debug`)

Persistir resultado em `<programa>/JS-MINING.md`.

## Recon orientada a achados (Recon-Driven Hunting)

### Secrets in-app

- chaves em JS
- respostas com excesso de dados sensíveis
- leaks em JWT/seed
- credenciais em storage local
- endpoints de debug ocultos

### Secrets por scraping

- StackOverflow/Pastebin/snippets públicos
- combinações `empresa + segredo`

### Secrets em GitHub/GitLab

- org oficial + contas pessoais de colaboradores
- code search por domínio + `password/token/secret`
- validar impacto real da credencial com `keyhacks` e `dora`

### CVE spraying

- **Recon-heavy**: escanear superfícies que outros ignoram.
- **Future-bugs**: validar CVEs recém divulgadas antes da massa.
- **Gold standard**: combinar ambas.

## Execução padrão no workspace

Preferência operacional:

```bash
cd tooling/bugbounty-docker && ./run.sh <comando>
```

Pipelines úteis:

- `./run.sh bb-recon target.com`
- `./run.sh subfinder -d target.com -all -recursive`
- `./run.sh nuclei -l live.txt -severity high,critical`

## Qualidade e memória

- consultar `<programa>/ATTEMPTS.md` antes de repetir teste
- registrar sessão em `HISTORY.md`
- atualizar `CONTEXT.md` após achados relevantes
- manter foco em impacto pagável (RCE, SSRF interna, IDOR/BOLA, ATO, exfil PII, auth bypass, business logic)

## Entregáveis mínimos

- ativos vivos priorizados
- mapa de stack e autenticação
- `JS-MINING.md` atualizado
- shortlist de 3-5 vetores de maior ROI
