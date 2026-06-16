---
name: "business-logic · data/logic-audit"
capability_id: business-logic
doc_id: business-logic__data-logic-audit
source_id: data/logic-audit
vuln_class: null
impact_tier: 2
tags: [idor, auth-bypass, race-condition]
---
# Metodologia de Audit de Lógica

Metodologia canônica para falhas de lógica, autorização e abuso de workflow.

Fontes consolidadas:

- `/home/lucas/Downloads/logic-methodology.md`
- `bug-reaper-main/references/vulnerabilities/idor.md`
- `bug-reaper-main/references/vulnerabilities/auth-bypass.md`
- `bug-reaper-main/references/vulnerabilities/biz-logic.md`

## Objetivo

Executar requests (ou sequências) inesperadas que forçam o sistema a operar fora das regras de negócio e de autorização, com impacto real e reproduzível.

## Princípios

1. Aprender a aplicação antes de explorar.
2. Priorizar mecanismos críticos e complexos.
3. Testar suposições implícitas do fluxo "normal".

## Fase 1 — Learn the App (profundo)

### 1.1 Perfil de arquitetura

Mapear:

- backend (linguagem/framework e implicações)
- frontend (React/Angular/Next/Nuxt etc.)
- autenticação (user/pass, email/pass, SSO/SAML, OAuth/OIDC)
- pacotes client-side e JS customizado
- tipo de API (REST/GraphQL/interna/externa)
- presença de CORS e WebSockets

Sinais de risco:

- comparação frouxa (`==`) em JS/PHP
- validação de sessão inconsistente entre endpoints
- controles só no client-side
- sessão em `localStorage`

### 1.2 Inventário de objetos críticos

Identificar objetos com alto impacto:

- usuário
- mensagens/conversas
- conta financeira/wallet
- pedidos/faturas/subscription

Pergunta-guia: qual é o pior cenário para o cliente?

### 1.3 Modelo de sessão

Classificar token de sessão:

1. cookie opaco
2. cookie com dados sem assinatura
3. cookie com dados assinados
4. JWT
5. `localStorage`/`sessionStorage`

Essa classificação direciona testes de IDOR, auth bypass e session abuse.

### 1.4 Modelo de controle de acesso

Mapear controles:

- RBAC
- DAC
- PBAC

Quanto maior a combinação de modelos, maior a chance de gap.

## Fase 2 — Enumeração de mecanismos por CRUD

Cada mecanismo deve virar uma unidade testável.

Registrar para cada um:

- endpoint(s)
- método HTTP
- pré-condições (`role`, membership, policy)
- objeto afetado
- impacto esperado

Template mínimo:

```text
Mecanismo: <nome>
Requests: <lista>
CRUD: <C/R/U/D>
Auth esperada: <qual>
Objeto alvo: <qual>
Teste IDOR?: sim/nao
Teste ACV?: sim/nao
```

## Fase 3 — Execução dos testes

### 3.1 Ausência de controles

Procurar controles faltantes em mecanismos sensíveis:

- auth ausente
- checagem de `role` ausente
- membership/policy ausente
- rate limit ausente em ação crítica

### 3.2 Bypass de controles

Quando o controle existe, tentar bypass:

- path fuzzing e method confusion
- padrões de acesso inesperados (IP direto, host alternativo, h2/h1)
- proxy/header confusion (`X-Forwarded-*`)
- hidden params (`isAdmin`, `role`, flags)
- salto de etapas (workflow incompleto)

### 3.3 IDOR/BOLA sistemático

Método de duas contas:

1. criar conta A e B
2. obter objeto da A
3. tentar acessar/alterar/deletar com B
4. medir impacto real

Perguntas-chave por mecanismo:

- a resposta muda com a identidade do cliente?
- a identidade vem da sessão?
- há ID assinado (JWT etc.)?
- há ID controlável em `query/body/path`?

### 3.4 OAuth/SSO

Cobrir em OAuth:

- `state` ausente/reutilizável
- bypass de `redirect_uri` (domínio, subdomínio, path, regex, pollution)
- confusão de `grant type` (`code`, `token`, híbridos)
- scope escalation
- leakage de token/code em redirect/fragmento

Cobrir em SSO/SAML:

- edge cases de NameID
- conflito entre contas SSO e não-SSO
- fluxo de linking e account recovery

### 3.5 Business logic e race conditions

Testar:

- tampering de preço/quantidade
- reutilização/empilhamento de cupão
- bypass de workflow obrigatório
- concorrência (double-spend, limit overrun)

## Fase 4 — Validação e reportabilidade

Só promover finding quando houver:

- request/response de prova
- impacto concreto para utilizador real
- reprodutibilidade sem pré-condições irreais

Aplicar 7-question gate antes de reportar.

## Checklist por sessão

1. Li `CONTEXT.md`, `ATTEMPTS.md`, `IDEAS.md`?
2. Mapeei mecanismos críticos do ciclo atual?
3. Executei 2-account IDOR nos endpoints de maior valor?
4. Testei ao menos um fluxo de autenticação (reset/OAuth/SSO)?
5. Registrei tentativas em `ATTEMPTS.md` e resumo em `HISTORY.md`?

## Entregáveis mínimos

- mapa de mecanismos críticos
- shortlist de falhas com PoC (IDOR/ACV/OAuth/biz-logic)
- backlog priorizado em `IDEAS.md` para próxima rotação
