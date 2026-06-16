---
name: "report-writing · data/cvss-by-vuln"
capability_id: report-writing
doc_id: report-writing__data-cvss-by-vuln
source_id: data/cvss-by-vuln
vuln_class: null
impact_tier: 3
tags: [rce, command-injection, deserialization, ssrf, sqli, xss, idor, xxe, ssti, lfi, path-traversal, auth-bypass, priv-esc, csrf, open-redirect, race-condition, account-takeover]
---
# CVSS by Vulnerability Class — vetores prontos

> Vetores CVSS 3.1 prontos por classe de vulnerabilidade. **Use como referência rápida**, não copie cego — ajusta as metrics para o impacto real do teu finding.

**Calculator de referência:** https://www.first.org/cvss/calculator/3.1

---

## Tabela de CVSS Metrics — entender antes de copiar

| Metric | Valores | Quando |
|---|---|---|
| **Attack Vector (AV)** | N=Network, A=Adjacent, L=Local, P=Physical | Web app/API: quase sempre **N** |
| **Attack Complexity (AC)** | L=Low, H=High | **L** se basta enviar request; **H** se precisa de race condition / específica config |
| **Privileges Required (PR)** | N=None, L=Low, H=High | **N** se anônimo; **L** se conta básica; **H** se admin |
| **User Interaction (UI)** | N=None, R=Required | **R** se vítima precisa clicar/visitar (XSS, CSRF) |
| **Scope (S)** | U=Unchanged, C=Changed | **C** se cruza trust boundary (SSRF para IMDS, XSS atinge subdomínio diferente) |
| **Confidentiality (C)** | N=None, L=Low, H=High | **H** se acesso a PII massivo / credentials / secrets |
| **Integrity (I)** | N=None, L=Low, H=High | **H** se write/delete arbitrário em dados de outros |
| **Availability (A)** | N=None, L=Low, H=High | **H** se DoS persistente; **L** se DoS temporário |

---

## Vetores prontos por classe

### IDOR / BOLA

| Variante | Vector | Score |
|---|---|---|
| **Read IDOR** (acesso a dados de outro user) | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | **6.5** |
| **Write IDOR** (modificar dados de outro user) | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | **8.1** |
| **Delete IDOR** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H` | **8.1** |
| **Read em PII massivo (GDPR-grade)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | **7.7** |
| **IDOR em billing (read transactions)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | **6.5** |
| **BOLA em admin endpoint (vertical privesc)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` | **9.9** |

### XSS

| Variante | Vector | Score |
|---|---|---|
| **Reflected XSS (qualquer)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | **6.1** |
| **Reflected XSS sem auth, em admin context** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N` | **8.2** |
| **Stored XSS em campo público** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N` | **6.4** |
| **Stored XSS em admin panel (steal admin session)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N` | **8.7** |
| **DOM XSS via location.hash** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | **6.1** |
| **Self-XSS isolado** | NÃO REPORTAR (sem chain a CSRF/clickjack) | n/a |
| **Self-XSS chained com CSRF/clickjack para trigger** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N` | **8.2** |

### SQL Injection

| Variante | Vector | Score |
|---|---|---|
| **SQLi unauthenticated com data extraction** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** |
| **SQLi authenticated com data extraction** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8** |
| **Blind SQLi (slow extraction only)** | `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N` | **5.9** |
| **SQLi → RCE via file write** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | **10.0** |
| **Auth bypass via SQLi (`' OR 1=1--` no login)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** |

### SSRF

| Variante | Vector | Score |
|---|---|---|
| **SSRF blind (OOB callback only)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` | **4.3** |
| **SSRF full read (internal services)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | **7.7** |
| **SSRF → cloud metadata (read only)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | **7.7** |
| **SSRF → IAM credentials → cloud takeover** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` | **9.6** |
| **SSRF unauthenticated → IMDS → IAM** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | **10.0** |
| **SSRF para LFI via file://** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | **7.7** |

### RCE / Command Injection

| Variante | Vector | Score |
|---|---|---|
| **RCE unauthenticated** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** |
| **RCE authenticated (low privilege)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8** |
| **RCE em admin panel (admin already)** | `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` | **7.2** |
| **Command injection blind (OOB only)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L` | **5.0** |
| **RCE via file upload (autenticado)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8** |
| **RCE via deserialization** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** |

### Auth Bypass / Authentication

| Variante | Vector | Score |
|---|---|---|
| **Full authentication bypass (login any user)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | **9.1** |
| **Password reset poisoning → ATO** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` | **8.1** |
| **OAuth redirect_uri bypass → token theft → ATO** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` | **8.1** |
| **2FA/MFA bypass** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | **8.1** |
| **JWT alg:none / signature stripping** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | **8.1** |
| **Session fixation** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` | **8.1** |
| **Predictable session tokens** | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` | **8.1** |

### Mass Assignment / Privilege Escalation

| Variante | Vector | Score |
|---|---|---|
| **Mass assign para admin role** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` | **9.9** |
| **Mass assign para flag billing/credits** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` | **6.5** |
| **Vertical privesc (user → admin)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` | **9.9** |

### CSRF

| Variante | Vector | Score |
|---|---|---|
| **CSRF em ação sensível (mudar email/password)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` | **8.1** |
| **CSRF em ação não-sensível (post comment)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` | **4.3** |
| **CSRF em ação destrutiva (delete account)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H` | **8.1** |

### Open Redirect

| Variante | Vector | Score |
|---|---|---|
| **Open redirect isolado** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N` | **5.4** ou n/a (muitos programs não pagam) |
| **Open redirect chained com OAuth → ATO** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N` | **8.7** |

### File Upload

| Variante | Vector | Score |
|---|---|---|
| **Upload de webshell → RCE** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8** |
| **Upload com path traversal → arbitrary write** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8** |
| **Stored XSS via SVG upload** | (usar vetor de Stored XSS) | 6.4 - 8.7 |

### XXE / XML External Entity

| Variante | Vector | Score |
|---|---|---|
| **XXE blind (OOB only)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` | **4.3** |
| **XXE full read (file://)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | **7.7** |
| **XXE → SSRF → cloud metadata** | (usar vetor de SSRF) | 7.7 - 10.0 |

### SSTI / Template Injection

| Variante | Vector | Score |
|---|---|---|
| **SSTI → RCE (Jinja2/Twig/Freemarker)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8** |
| **SSTI sandboxed (apenas info disclosure)** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | **6.5** |

### GraphQL

| Variante | Vector | Score |
|---|---|---|
| **GraphQL introspection em prod (sozinho)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | **5.3** ou n/a (sem chain, muitos não pagam) |
| **GraphQL field-level auth missing → IDOR-like** | usar vetor IDOR | 6.5 - 9.9 |
| **GraphQL batching → bypass rate limit → brute force** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | **7.5** |

### Cache Poisoning / HTTP Smuggling

| Variante | Vector | Score |
|---|---|---|
| **HTTP request smuggling (CL.TE / TE.CL)** | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H` | **9.0** |
| **Web cache poisoning (XSS)** | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N` | **8.0** |
| **Web cache deception (PII leak)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N` | **7.4** |

### Subdomain Takeover

| Variante | Vector | Score |
|---|---|---|
| **Takeover ativo (atacante controla DNS de sub do alvo)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N` | **8.7** (com phishing chain) |
| **Takeover de sub abandonada (sem cookie context)** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` | **5.3** |

### LLM / AI

| Variante | Vector | Score |
|---|---|---|
| **Prompt injection → exfil PII de outros utilizadores** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` | **9.3** |
| **Indirect prompt injection via documento upload** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N` | **7.6** |
| **Chatbot IDOR (vê outras conversas)** | usar IDOR vector | 6.5 - 7.7 |

---

## REGRA DE OURO — Score honesto

> **Não infla. Aceita downgrade.**

Triagers sabem CVSS. Quando inflas, ganhas:
- ❌ Tempo perdido em discussão
- ❌ Reputação de "auto-rater"
- ❌ Reports futuros olhados com mais ceticismo
- ❌ Possível ajuste para baixo + redução de bounty

Quando reportas honesto:
- ✅ Triage rápida
- ✅ Possível ajuste para CIMA se argumentas bem o impacto de negócio
- ✅ Construção de relação com o programa
- ✅ Convites para programas privados

### Quando subir score legitimamente

- **Crown jewel demonstrado:** "este endpoint controla wallet com $X — risco financeiro direto"
- **Massa afetada quantificada:** "vimos `count(*) = 250000` na tabela users"
- **Compliance impacto:** "PII includes SSN/medical data → HIPAA/GDPR notification trigger"
- **Chain demonstrada:** "este bug + bug X já reportado = full ATO"

### Quando aceitar downgrade sem briga

- Programa mostra Compensating Controls que não viste no recon
- Pre-condição mais alta do que pensavas (ex: precisa role específico que tu tinhas mas é raro)
- Impacto realmente menor (ex: read IDOR onde só nomes de utilizador são retornados, não data sensível)
- Triage explica com argumento técnico válido — não argumenta de volta

### Anti-padrões de scoring

| Erro | Por quê |
|---|---|
| Marcar S:C sem demonstrar cross-boundary | Triagers checam — vão downgradear |
| C:H em IDOR onde só lê name+email | C:H é PII massiva, não dados básicos |
| AC:L em race condition sem PoC reproduzível | Race exige timing → AC:H |
| PR:N em endpoint que precisa cookie de sessão | PR:L se precisa qualquer auth |
| UI:N em XSS que precisa vítima clicar link | XSS reflected/stored quase sempre tem UI:R |

---

## Quick Decision Tree

```
Tenho execution de código no servidor?
  └── SIM → RCE (8.8 - 10.0 dependendo de PR/AC)
  └── NÃO ↓

Acesso a credenciais (DB, IAM, API keys)?
  └── SIM → 8.1 - 10.0 (depende de uso real provado)
  └── NÃO ↓

Modificação/leitura de dados de OUTROS users?
  └── SIM → IDOR/BOLA (6.5 - 9.9)
  └── NÃO ↓

Tomada de conta (ATO)?
  └── SIM → 8.1 - 9.1 (depende de pre-conditions)
  └── NÃO ↓

Execução de JS no browser de OUTRO user?
  └── SIM → XSS (6.1 - 8.7 dependendo de stored/admin)
  └── NÃO ↓

Bypass de proteção sem impacto direto demonstrado?
  └── PARA. Ver hunting-rules.mdc § "Bugs Teóricos = Tempo Perdido"
```

---

## Referências

- CVSS 3.1 spec: https://www.first.org/cvss/v3.1/specification-document
- CVSS Calculator: https://www.first.org/cvss/calculator/3.1
- HackerOne severity guide: https://docs.hackerone.com/en/articles/8473038
- OWASP Risk Rating: https://owasp.org/www-community/OWASP_Risk_Rating_Methodology
