---
name: "platform-knowledge · data/program-selection"
capability_id: platform-knowledge
doc_id: platform-knowledge__data-program-selection
source_id: data/program-selection
vuln_class: null
impact_tier: 3
tags: [rce, ssrf, xss, idor, csrf]
---
# Program Selection — escolher onde caçar

> Bug bounty é tanto **escolha de programa** quanto **skill técnica**. Um hunter com média habilidade em programa novo bate hunter pro em programa saturado.

---

## A pergunta-âncora

> **"Onde está o ROI mais alto para mim, agora, considerando o meu skill set, tempo disponível, e maturidade do programa?"**

ROI = (esperança de payout × probabilidade de achar bug) − (tempo × custo de oportunidade)

---

## Matriz de Critérios — score cada candidato

| Critério | Peso | Como avaliar | Score 1-5 |
|---|---|---|---|
| **Scope size** | Alta | Quantos assets? Wildcard? Tipos? | 5 = wildcards múltiplos + mobile + API |
| **Bounty table** | Alta | Críticos pagam $XXk+? Mediums tem floor? | 5 = $20k+ critical, $1k+ medium |
| **Response time (SLA)** | Média | Tempo médio para 1ª resposta nos relatórios públicos | 5 = < 24h, 1 = > 30 dias |
| **Resolution time** | Média | Tempo médio bug→fix→bounty | 5 = < 14 dias |
| **Age do programa** | Média | < 6 meses vs > 3 anos | 5 = < 6 meses (menos saturado) |
| **Hacktivity / public reports** | Alta | Existem reports públicos? Que classes pagam? | 5 = > 50 reports públicos com $$$ |
| **Tech stack familiarity** | Alta | Conheces o stack (React/Node/AWS/etc.)? | 5 = stack que dominas |
| **Competition (signal/noise)** | Alta | Quantos hunters top no programa? | 5 = poucos top hunters visíveis |
| **Triage quality** | Média | Triagers bons? Não fecham como N/A injustamente? | 5 = triage justa documentada |
| **Safe harbor** | Crítica | Tem cláusula explícita? | 0 ou 5 (binário — sem safe harbor, NUNCA) |
| **VDP vs BBP** | Crítica | Programa paga ou só "agradece"? | 0 (VDP) ou 5 (BBP com bounties) |

**Score total = soma ponderada.** Programas com < 30/55 → skip.

---

## Estratégia por nível de experiência

### Beginner (0-5 bugs reportados)

**Foca em:**
- VDP de empresas grandes (Salesforce, Microsoft) — sem $, mas bom para reputação H1
- Programas com hacktivity ativa (vês padrões reais)
- Scope grande mas tech stack simples (tradicional web app, não fintech)
- Programas onde Lows são aceitos (ainda valem para signal)

**Evita:**
- Programas críticos saturados (Google VRP, Apple Bounty) — top 1% caça lá
- Smart contracts/Web3 (curva de aprendizagem alta)
- Programas com triage rigorosa (Critical-only)

### Intermediate (5-30 bugs reportados)

**Foca em:**
- Programas privados (private invites — convite via H1 leaderboard)
- Tech stacks específicos onde tens experiência (React, GraphQL, AWS)
- Programas < 1 ano de existência (menos saturados)
- Bug classes onde tens taxa de hit boa (escolhe 2-3 e domina)

**Evita:**
- Mass-recon spray-and-pray em wildcards públicos (saturado)
- Programas de SaaS gigantes onde só RCE/SSRF crítico paga ($, mas P5 lá não vale nada)

### Advanced (30+ bugs, top 10%)

**Foca em:**
- Programas direct (Google, Apple, Microsoft) — payouts altos, longer SLA
- Smart contract audits (Immunefi) — payouts $50k-$2M
- Crown jewel hunting deep em 1-2 alvos (3-6 meses por alvo)
- Web3 / DeFi (high stakes, low competition relativo)
- Source code review em programas que disponibilizam (Reddit, etc.)

---

## Red Flags — programas para evitar

| Sinal | Porque é red flag |
|---|---|
| Sem bounty table publicada | Vais investir tempo sem saber payout |
| Última resposta a report > 60 dias atrás | Programa abandonado ou under-staffed |
| Scope estreito ("apenas www.target.com") | Pouca surface = saturado |
| > 90% dos reports públicos fechados como N/A / Duplicate | Triage hostile ou programa over-tested |
| Sem cláusula de safe harbor | Risco legal (NUNCA testar) |
| "Não pagamos por XSS/CSRF/IDOR" | Excludes major bug classes |
| Bounty caps muito baixos vs critério de critical | $500 critical = exploitação não vale o tempo |
| Disclosure obrigatório em N dias mesmo sem fix | Pressão indevida |
| Resposta automática única em 30 dias | Bot triage = bugs morrem |
| Mudança recente de critérios de pagamento | Instável |

---

## Rotation Strategy — não fiques parado em 1 só

```
2-3 main targets        ← onde investes 70% do tempo (deep hunting)
1-2 exploration targets ← novos para avaliar (10% — primeira semana cada)
Opportunistic           ← 20% para programas onde ouves de novas features
```

**Rotação típica de 30 dias:**

| Semana | Atividade |
|---|---|
| 1 | Deep hunt em Main #1 + recon contínuo em #2 e #3 |
| 2 | Deep hunt em Main #2 + monitorar novos subdomínios em #1 e #3 |
| 3 | Deep hunt em Main #3 + avaliar 1-2 exploration targets novos |
| 4 | Voltar a #1 com fresh eyes + report writing + triage follow-up |

**Quando promover exploration → main?**
- Achaste 1 bug aceito → +1 ponto
- Tech stack alinhado com teu skillset → +1
- Sem competição visível → +1
- 3+ pontos = promote

**Quando demote main → out?**
- 2+ semanas sem nenhum sinal interessante apesar de tempo dedicado
- Programa fechou para newcomers (private-only) e perdeste convite
- Mudança hostil em policy

---

## Onde encontrar programas

| Plataforma | URL | Especialidade |
|---|---|---|
| HackerOne | https://hackerone.com/opportunities/all | Maior pool, melhor leaderboard |
| Bugcrowd | https://bugcrowd.com/programs | Boa variedade, VRT taxonomy |
| Intigriti | https://app.intigriti.com/programs | Foco europeu, payouts decentes |
| YesWeHack | https://yeswehack.com/programs | Foco francófono/europeu |
| Immunefi | https://immunefi.com/explore | Smart contracts/DeFi (payouts massivos) |
| Direct (Google VRP) | https://bughunters.google.com | Critical-only, payouts top |
| Direct (Apple) | https://security.apple.com/bounty | iOS/macOS, payouts top |
| Direct (Microsoft) | https://www.microsoft.com/msrc/bounty | Azure/Windows |
| disclose.io | https://disclose.io/ | VDPs (sem $, para iniciantes) |

---

## Workflow de avaliação rápida (15 min por programa)

1. **Lê policy completa** — scope, out-of-scope, exclusões de bug class, safe harbor
2. **Lê 5+ reports públicos** (se hacktivity disponível) — que classes pagam, qualidade da triage
3. **Roda recon mínimo** — `subfinder -d main-domain.com | wc -l` (gauge da surface)
4. **Verifica bounty table** — confirma que critical paga $X que justifica teu tempo
5. **Procura competição** — top hunters listados? Reports recentes muito frequentes?
6. **Decide:** main / exploration / skip

```bash
# Avaliação rápida via scripts
./scripts/scope_parser.py /caminho/scope.json | wc -l
# → quantos hosts no wildcard scope

cd tooling/bugbounty-docker
./run.sh subfinder -d main-domain.com -silent | wc -l
# → tamanho real da attack surface
```

---

## Notas finais

- **Não persigas a moda.** Quando todos atacam X, X já foi over-tested.
- **Especialização paga mais que generalização** — top hunters dominam 2-3 bug classes em 2-3 stacks.
- **Programa novo > programa famoso** (geralmente). Saturação mata ROI.
- **Lê os relatórios divulgados antes de hunt** — o que outros encontraram revela o que ficou.
- **Mantém memória.** A skill `recon-memory` + `<programa>/CONTEXT.md` é o que te diferencia em programa que voltas após semanas.
