---
name: "report-writing · data/triage-communication"
capability_id: report-writing
doc_id: report-writing__data-triage-communication
source_id: data/triage-communication
vuln_class: null
impact_tier: 3
tags: [xss, idor]
---
# Triage Communication — dos & don'ts

> A qualidade da tua **comunicação** com triagers é tão importante quanto a do report técnico. Reports excelentes são fechados quando os hunters comunicam mal. Reports medianos são pagos quando comunicação é profissional.

---

## DOs ✓

### No primeiro report

- ✓ **Resumo conciso (1-2 linhas) no topo** — triager decide se vale ler em 5 segundos
- ✓ **Steps to Reproduce numerados, exatos, reproduzíveis em < 5 min**
- ✓ **HTTP request/response COMPLETOS** copiáveis (não screenshots de Burp como única evidência)
- ✓ **Screenshots como APOIO**, não como única evidência
- ✓ **Vídeo de PoC walkthrough** para chains complexas
- ✓ **Impact section com exemplo concreto** ("um atacante consegue X, afetando N utilizadores")
- ✓ **CVSS vector + score** com justificativa de cada metric
- ✓ **Suggested remediation acionável** (não "validate input" genérico)
- ✓ **Indicar pre-conditions claramente** ("requires authenticated user", "no UI required")
- ✓ **PoC com `alert(document.domain)`** para XSS (não `alert(1)` que é ambíguo)

### Durante triage

- ✓ **Responde em < 24h** quando triager pergunta algo
- ✓ **Forneça info adicional pedida** rapidamente (creds, novo PoC, screenshots)
- ✓ **Mantém um tom profissional e colaborativo** — programa é parceiro, não inimigo
- ✓ **Confirma reprodução** quando triager dificuldade reproduzir — verifica de novo, considera environment differences
- ✓ **Educadamente sugere classificação** se discordas, com argumentos técnicos

### Pós-triage

- ✓ **Agradece o triager** quando bounty é pago
- ✓ **Pede disclosure** após resolution se programa permite (ajuda outros hunters + tua reputation)
- ✓ **Pede retest** se queres confirmar fix antes de disclosure
- ✓ **Aplica feedback** para próximos reports — triagers lembram quem melhora

---

## DON'Ts ✗

### Errors fatais

- ✗ **Submeter sem reproduzir 2x** — auto-FPs queimam credibilidade
- ✗ **Reportar bug que sabes ser excluído pela policy** — leitura de scope é obrigatória
- ✗ **Anexar credentials reais** ou PII real ("aqui tens o cookie do user X") — incident, não bug report
- ✗ **Inflar CVSS** para parecer mais grave (ver `cvss-by-vuln.md` § "Score honesto")
- ✗ **Fazer múltiplos reports do mesmo bug** porque "esqueceste de mencionar X" — adiciona como comment
- ✗ **Usar exfil destrutivo** ("dropei o database para provar")
- ✗ **DoS o programa** para provar rate limiting
- ✗ **Submeter o mesmo bug em 2 plataformas** (mesmo se o programa está em ambas)

### Comunicação ruim

- ✗ **Tom passivo-agressivo** ("Já reportei isto há 30 dias...")
- ✗ **Threats de disclosure** sem motivo justificado
- ✗ **Argumentar 5+ vezes sobre mesma classificação** — dois turnos de discussão é o máximo
- ✗ **Pedir bounty antecipadamente** ("eu só reporto se for $X")
- ✗ **Comparar com outros programas** ("Mas a empresa Y paga 10x mais por isto")
- ✗ **Submeter pedaços de report ao longo de dias** — submete completo

### Erros técnicos comuns

- ✗ **PoC com `alert(1)` em XSS** sem provar contexto da app — pode ser self-XSS, may not pay
- ✗ **Reports só com nuclei output** sem validação manual — auto-FP típico
- ✗ **Reports com "I think this might be vulnerable"** — incerteza = N/A
- ✗ **Reports sem confirmar exploitability** ("aqui está um endpoint /admin sem auth — talvez exploitable")
- ✗ **Esquecer de testar siblings** quando achas IDOR — Regra dos Siblings (`hunting-rules.mdc` #10)
- ✗ **Submeter vuln em third-party SaaS** que o programa usa mas não é dono (out-of-scope)

---

## Handling Disagreements (cooldown 24h)

Quando triager classifica diferente do que esperas:

### Step 1: 24h cooldown

**Não respondas no calor do momento.** Volta amanhã com cabeça fria.

### Step 2: Re-leia tudo

- O report original — está claro o impacto?
- A resposta do triager — qual a discordância exata? (Severity? CVSS? Closed as Informative? Marked Duplicate?)
- A policy do programa — alinha com o que pedes?

### Step 3: Compose argumento técnico (não emocional)

```markdown
Hi [triager name],

Thank you for reviewing this report. I'd like to respectfully discuss the severity classification.

Based on:
1. **Impact:** [argumento concreto com cenário realista]
2. **CVSS calculation:** [vector com cada metric justificada]
3. **Similar disclosed reports:** [link para 2-3 reports similares com classificação parecida]
4. **Affected scope:** [N utilizadores, $X em risco — quantificado]

I believe this should be classified as [proposed severity]. The current classification of [current severity] doesn't reflect [missing factor].

Happy to provide additional PoC or clarification. Thank you for your time.
```

### Step 4: Aceita o veredito

Se após 1 round de argumentação o triager mantém:
- **Aceita educadamente** ("Thanks for clarifying — I understand now")
- **Não argumenta de volta** uma 3ª vez
- **Anota em `<programa>/CONTEXT.md`** o aprendizado para próximo report

### Anti-padrões de disagreement

| Anti-padrão | Resultado |
|---|---|
| "This is clearly a P1, you're wrong" | Triager defensivo, nunca paga |
| "Your CVSS is wrong because..." (5x) | Marcado como difficult, future reports olhados com ceticismo |
| Threatening public disclosure | Banimento da plataforma |
| Tagging managers/staff sem motivo | Escalation aborrece, não acelera |

---

## Handling Duplicates

### Quando recebes "Duplicate":

- **HackerOne:** ainda ganhas +2 reputation por dup
- **Bugcrowd:** depende, geralmente nada ou mínimo
- **Intigriti:** sem reputation gain, mas sem perda

### O que NÃO fazer

- ✗ **Não argumentes** "mas eu reportei primeiro" se o triager confirma — eles têm o histórico
- ✗ **Não peças** "qual era o report duplicado?" — geralmente confidencial
- ✗ **Não submetas variantes** do mesmo bug esperando que uma "vingue" — viola spam policy

### O que fazer

- ✓ **Move on** rapidamente — gasta o tempo em next bug
- ✓ **Anota em `<programa>/HISTORY.md`** para não retentar a mesma classe (a menos que descubras nova surface)
- ✓ **Foca em variantes** (ver A→B Cluster Hunt em `hunting-rules.mdc`) — siblings ainda podem ser únicos
- ✓ **Aprende:** dup = sinal que outros hunters também olharam aqui — pode ser surface saturada

---

## Post-Resolution

### Pedindo disclosure

H1 e Bugcrowd permitem disclosure após resolução. Procedimento:

1. Após "Resolved" status, espera 7-30 dias (programa precisa internal review)
2. Comenta no report:
   ```
   Hi team, would you consider disclosing this report? It would help other researchers and demonstrate your security practices.
   ```
3. Programa pode aceitar, pedir redação (alguns dados sensíveis) ou recusar
4. Se aceito: público em hacktivity → tua reputation aumenta

### Pedindo retest

Quando programa diz "Fixed":

```
Thank you for the fix! I'd like to perform a retest to confirm the patch is robust.

Reproduction with original PoC: [funciona / bloqueado]
Variant attempts: [tentei encoding X, bypass Y — todos blocked]

Confirming the fix is effective. Thank you for the bounty!
```

Se encontras bypass durante retest:
- **Submete como comment no report original** (não cria novo report)
- Geralmente retest com bypass = bonus bounty

### Pedindo bonus

Razões válidas:
- Chain demonstrada além do report original
- Quality of writeup excecional (programa often menciona por iniciativa própria)
- Speed (primeiro a reportar feature recém-deployed)
- Critical em programa que usualmente paga menos

Razões inválidas:
- "Eu mereço mais"
- Comparar com outros bugs/programas
- Pedir muito frequentemente

---

## Comunicação por classe específica

### Bugs com PII risk

Quando o bug expõe PII:
- ✓ **REDACT real PII em screenshots** (use ████ para emails/names/IDs)
- ✓ **NÃO inclua dump completo de PII** no report
- ✓ **Mostra apenas estrutura** ("retorna {name, email, address, ssn}") + contagem
- ✓ **Pede ao programa** instruções de onde enviar PoC sensível se necessário
- ✓ **Notification trigger:** se afeta GDPR/HIPAA/PCI, programa pode ter obrigação legal — adiciona heads-up

```markdown
Note: This vulnerability exposes PII that may trigger GDPR/HIPAA notification
requirements. I have NOT exfiltrated any real user data. The PoC uses only
test accounts I created. The redacted screenshot shows the data structure
returned, with a row count of [N] visible via response Content-Length.

If you need additional evidence in a secure channel, please advise.
```

### Bugs com creds extraction

- ✓ **REDACT credentials no report**
- ✓ **Confirma que creds funcionam SÓ via** `aws sts get-caller-identity` (ou equivalente) — não enumera mais
- ✓ **Pede rotação imediata** das creds expostas
- ✓ **Oferece transmissão das creds** via canal seguro do programa (PGP, signal, secure form)

### Bugs em programas de governo/saúde

- ✓ Tom MAIS formal
- ✓ Compliance hooks frequentes (HIPAA / FedRAMP / etc.) — menciona explícito
- ✓ Disclosure quase sempre proibida ou muito longa — confirma na policy

### Smart contracts (Immunefi)

- ✓ **PoC reprodutível** em Foundry/Hardhat com fork da mainnet
- ✓ **Quantifica TVL impactado** ("este bug permite drenar X% do contrato Y, equiv $Z")
- ✓ **Demonstra exploitação** sem actually executar on mainnet
- ✓ **Suggest fix** específico (linha de código a alterar)

---

## Templates de mensagens comuns

### Quando triager pede mais info

```
Hi [name],

Sure, here are additional details:

[response to specific request]

[novo screenshot / log / PoC]

Let me know if you need anything else. Thanks!
```

### Quando bug é confirmado mas pendente bounty

```
Hi [name],

Thanks for the confirmation. I understand bounty processing takes time. Just wanted to check if there's any blocker on the bounty side I can help clarify.

Looking forward to next steps.
```

### Quando programa demora 30+ dias sem update

```
Hi team,

Hope you're well. I'm following up on report #[ID] which was triaged on [date]. Is there an estimated timeline for resolution?

I'm available if any additional information would help. Thanks!
```

### Quando achas bypass em fix

```
Hi [name],

I performed a retest of report #[ID] following the recent fix. Unfortunately, I found that the fix can be bypassed:

[steps]

[new PoC]

This appears to be a partial fix. Happy to discuss the full mitigation. Thank you!
```

---

## Métricas de comunicação saudável

| Métrica | Saudável |
|---|---|
| Tempo médio de resposta a triager | < 24h |
| Rounds de discussão por report | 1-3 (raramente mais) |
| Reports auto-fechados (sem resposta minha) | < 5% |
| Reports sem rebid após "Informative" | sempre — aceita o verdict |
| Tone (medido por sentiment) | Profissional, colaborativo |

Se a tua média ultrapassa estes — recalibra. Triagers são pessoas, e a relação importa.
