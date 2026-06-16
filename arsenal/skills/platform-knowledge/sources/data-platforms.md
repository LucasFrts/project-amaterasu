---
name: "platform-knowledge · data/platforms"
capability_id: platform-knowledge
doc_id: platform-knowledge__data-platforms
source_id: data/platforms
vuln_class: null
impact_tier: 3
tags: [rce, ssrf, sqli, xss, idor, auth-bypass, account-takeover]
---
# Platforms — H1, Bugcrowd, Intigriti, YesWeHack, Direct

> Cada plataforma tem **regras próprias de scoring, taxonomia, comunicação e métricas**. Conhecer estas regras melhora taxa de aceite e payout.

---

## HackerOne (h1)

URL: https://hackerone.com

### Reputation math

HackerOne usa **Signal score** + **Reputation points** + **Impact score**. Triagers veem estes números antes de te triagear.

**Signal score** (0-7) = média de severidade dos teus reports aceitos:
- 7 = só Critical aceitos
- 0 = só N/A / Spam

**Reputation points** por outcome:
| Outcome | Pontos |
|---|---|
| Resolved (single report) | +7 |
| Triaged | +3 |
| Informative (closed) | -2 |
| Not Applicable | -5 |
| Spam | -10 |
| Duplicate (after triage) | +2 (sim, ganhas pontos) |
| Self-closed | 0 |

**Critical impact:** report Critical aceito = bonus reputation além de bounty.

### Como otimizar

- **Mata reports fracos antes de submeter** — N/A custa -5; spam -10. Vale mais não submeter.
- **Acumula 7+ Signal antes de pedir invites privados** — Programas privados convidam por Signal score.
- **Prefere private programs** — mesma quality, menos competition, melhor SLA.
- **Reports Critical detalhados > 5 mediums** — Signal é média, então 1 Critical sobe muito.

### Estrutura de report (formato H1)

```markdown
**Summary:**
[1-2 linhas]

**Steps to Reproduce:**
1. ...
2. ...

**Impact:**
[parágrafo de impacto]

[Anexar screenshots/videos via UI da H1, NÃO via link external]
```

### Bounty / Disclosure

- **Bounties** pagos via PayPal/Coinbase/wire — set up early
- **Disclosure** opcional, requer concordância do programa — pede educadamente após resolução
- **Retest** — H1 oferece "Retest" feature; usa quando programa pede confirmação de fix
- **Bonus** — programas podem dar bonus por: chain, criatividade, qualidade do report, retest

### Reports atípicos

- **Hacker activity feed:** pesquisa relatórios públicos do programa antes de submeter (evita duplicates óbvios)
- **CVSS:** H1 usa CVSS 3.0 ou 3.1 — vetor obrigatório; calculator integrado no UI
- **Programa fecha como Informative?** revisa se o impacto está claro antes de disputar (ver `triage-communication.md`)

---

## Bugcrowd

URL: https://bugcrowd.com

### VRT (Vulnerability Rating Taxonomy)

Bugcrowd usa **VRT** em vez de CVSS direto. URL: https://bugcrowd.com/vulnerability-rating-taxonomy

**Tiers:**
| Tier | Mapeia para |
|---|---|
| **P1** | Critical (RCE, ATO, full DB exfil, full auth bypass) |
| **P2** | High (stored XSS admin, SSRF + cloud metadata, SQLi authenticated) |
| **P3** | Medium (read IDOR, reflected XSS, weak auth) |
| **P4** | Low (info disclosure, missing rate limit com PoC, weak crypto) |
| **P5** | Informational (não pago) |

**Por que VRT em vez de CVSS:**
- Mais previsível — categoria → tier sem cálculo
- Programas customizam: "P3 default, mas se afetar PII de > 1000 users → P2"

### Como reportar

```markdown
**VRT Category:** [exato — copy from VRT page]
**Suggested VRT Subcategory:** [se aplicável]
**Severity:** P1 / P2 / P3 / P4 / P5

**Description:** [1-2 paragrafos]

**Reproduction Steps:** [numerados]

**Impact:** [parágrafo claro]
```

### Crowd-sourced triage

Bugcrowd usa hunters experientes (não só staff) para triagear. Significa:
- **Triage mais rápida** geralmente
- **Triagers podem entender chain melhor** (são hunters)
- Mas: **podem ter vieses** — sê extra claro em chains complexas

### Métricas a observar

- **Acceptance rate** % — quanto maior, melhor (sinal para programas)
- **Average bounty** — média do que ganhaste
- **Researcher score** — agregado de qualidade

---

## Intigriti

URL: https://app.intigriti.com

### Foco

- Forte presença na **Europa** (GDPR top of mind)
- Programas com tendência a pagar **smart contracts / Web3**
- Severidade via **CVSS 3.1** (vetor obrigatório)
- Bounty calculator visível no programa (transparência)

### Estrutura de report

Similar a H1 — markdown livre. Recomendado:

```markdown
## Description
## Steps to Reproduce
## Proof of Concept
## Impact (with CVSS vector)
## Mitigation
```

### Particularidades

- **Email per programa:** muitas empresas requerem registro com email tipo `hunter@yourname.intigriti.me` para acesso a portais privados — anota em `<programa>/CONTEXT.md`
- **Out-of-scope explícito frequente:** lê com atenção — Intigriti penaliza reports fora de scope mais agressivamente
- **Wallet via SEPA / wire** — set up early
- **Bounty cap visível** — sabes max upfront

### Programs to watch

- Bug Bounty Switzerland (alvos suíços, payouts decentes)
- DigitalOcean (Intigriti host)
- Programas de fintechs europeias

---

## YesWeHack

URL: https://yeswehack.com

### Foco

- **Francófono** original, agora europeu mais amplo
- Forte em **government / public sector** programs
- VDPs e BBPs misturados
- Severidade via CVSS 3.1

### Estrutura de report

- Similar a H1/Intigriti
- **Aceita reports em FR/EN/PT** — escreve em EN para alcance amplo
- **Dojo** (yeswehack.com/dojo) — labs grátis para treino, alguns geram CTF-like recompensas

### Particularidades

- Comunicação geralmente formal (corporate culture)
- Tempo de resposta variável — VDP públicos podem demorar
- Bounty payouts geralmente via wire transfer

---

## Direct Programs (sem plataforma intermediária)

### Google VRP

URL: https://bughunters.google.com

- **Payouts top da indústria** ($31k-$500k+ por critical)
- **Critical-only** mindset — Lows raramente pagos
- Aceita reports em **vrp@google.com** ou portal dedicado
- **Slow SLA** — 30-90 dias para resolução, mas pagam bem
- **Categories:** Web (websec), Mobile (Android), Chrome, Cloud (GCP), AI (Gemini)

### Apple Security Bounty

URL: https://security.apple.com/bounty

- **iOS / macOS / Safari** focado
- Payouts massivos para zero-clicks ($1M+) e RCE em kernel ($250k+)
- Web (icloud.com) tem tier separado, payouts menores
- Triagem **muito lenta** (3-12 meses comum)

### Microsoft MSRC

URL: https://www.microsoft.com/msrc/bounty

- **Azure / Office 365 / Windows / Edge** programs distintos
- Payouts variáveis; Azure Critical = $40k-$60k
- Process via portal MSRC
- Aceitação de "limited proof" — não precisa exfil massivo

### Outros direct programs valiosos

- **GitHub Bug Bounty** (https://bounty.github.com) — $4k-$30k+
- **GitLab** (https://about.gitlab.com/security/bug-bounty/) — competitivo
- **Reddit** (https://hackerone.com/reddit) — open source, source review possível
- **Mozilla** (https://www.mozilla.org/en-US/security/bug-bounty/) — Firefox / SOPS

---

## Self-hosted VDPs

Programas em portais próprios (não em plataforma). Lista parcial:

- **Coinbase:** https://hackerone.com/coinbase (private)
- **Binance:** https://www.binance.com/en/bug-bounty (próprio)
- **Cloudflare:** https://hackerone.com/cloudflare (private)
- **Many enterprises:** disclose.io VDPs

**Particularidades:**
- Setup de comunicação direta (email PGP geralmente)
- Sem reputation cross-platform — começa do zero
- Pode pagar menos por relação direta (sem fee da plataforma) ou mais (sem cap)

---

## Smart Contract / Web3

### Immunefi

URL: https://immunefi.com

- **Payouts massivos:** $50k - $2M+ por critical (proportional to TVL)
- **Severity por TVL** — quanto $ está em risco?
- **Reports formais com PoC em Foundry/Hardhat exigidos**
- **Triage por security firms** (Trail of Bits, etc.) — alta qualidade exigida
- Categorias: smart contracts, websites & apps, blockchain/DLT

**Para entrar:**
- Aprende Solidity (mínimo)
- Estuda Damn Vulnerable DeFi (https://www.damnvulnerabledefi.xyz/)
- Lê reports públicos no [Rekt](https://rekt.news) e [Immunefi blog](https://medium.com/immunefi)

---

## Comparação rápida — qual plataforma escolher

| Need | Plataforma |
|---|---|
| Comecei agora — VDP para signal | HackerOne / disclose.io |
| Quero competir com top hunters | HackerOne / Bugcrowd |
| Foco europeu / GDPR | Intigriti / YesWeHack |
| Smart contracts / DeFi | Immunefi |
| Big payouts em mobile | Apple SB / Google VRP |
| Cloud (Azure/AWS) | Microsoft MSRC / direct AWS VRP |
| Source code disponível | direto em GitHub do alvo (Reddit, GitLab) |

---

## Cross-platform best practices

- **Não submetas o mesmo report em duas plataformas** (mesmo se o alvo está em ambas) — viola regras
- **Mantém um spreadsheet de submissions** com plataforma, ID, status — facilita follow-up
- **Tax docs:** todos os payouts > $X precisam reporting fiscal — set up early (W-8BEN para US-based, etc.)
- **Wallet/payment method:** confirma que tens método aceite na plataforma antes do primeiro report
- **PGP key:** registra chave PGP para comms sensíveis (especialmente direct programs)
- **OPSEC:** evita revelar identidade real em handle público se preferes anonimato — escolhe handle único e mantém

---

## Métricas a trackear cross-platform

| Métrica | Por quê importa |
|---|---|
| **Reports submitted** | Volume — sinal de atividade |
| **Acceptance rate %** | Qualidade — alvo > 80% |
| **Avg bounty per report** | ROI — mede onde focar |
| **Avg time to triage** | Por programa — quais responder rápido |
| **Avg time to bounty payment** | Cashflow — quais te pagam rápido |
| **Total bounties YTD** | Resultado — ajuda escolher programs |

Mantém em `data/docs/metrics.md` (cria quando começares a tracker) ou em sheet pessoal.
