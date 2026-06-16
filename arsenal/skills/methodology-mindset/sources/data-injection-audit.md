---
name: "methodology-mindset · data/injection-audit"
capability_id: methodology-mindset
doc_id: methodology-mindset__data-injection-audit
source_id: data/injection-audit
vuln_class: null
impact_tier: 3
tags: [rce, command-injection, deserialization, ssrf, sqli, xss, ssti, auth-bypass, open-redirect, account-takeover]
---
# Metodologia de Audit de Injeção

Metodologia canônica para vulnerabilidades de injeção (client-side, server-side e database).

Fontes consolidadas:

- `/home/lucas/Downloads/injection-methodology.md`
- `.cursor/skills/ctf-web/SKILL.md`
- `bug-reaper-main/references/vulnerabilities/*.md`

## Objetivo

Identificar input controlado pelo atacante que provoca comportamento inesperado e converter essa quebra em impacto técnico real.

## Workflow em 4 passos

1. **Fuzz** para detectar variação.
2. Determinar **onde** ocorre a quebra.
3. Explicar **por que** a quebra ocorre.
4. **Weaponizar** para PoC com impacto.

## Passo 1 — Fuzzing orientado a baseline

Para cada vetor:

- capturar request/response baseline
- injetar payloads simples e comparar resposta
- medir variações em status, tamanho, headers, corpo e timing

Alvos prioritários:

- parâmetros (`query`, `body`, `path`)
- headers e cookies
- pontos refletidos no DOM

Payload inicial recomendado:

- type confusion (`null`, inteiro em campo string)
- caracteres especiais (`'`, `"`, `` ` ``, `<`, `>`, `@`, `${}`)
- payload grande (stress de parser)
- variações de encoding (url, double-url, unicode)

## Passo 2 — Local da quebra

Classificar em uma das três famílias:

### A) Injeção client-side

Sinais:

- input refletido/renderizado no DOM
- renderização de elemento não esperado
- sink perigoso (`innerHTML`, `document.write`, `eval`-like)

### B) Injeção server-side

Sinais:

- erro 5xx antes da renderização
- mudança de comportamento sem reflexão no DOM
- interação externa inesperada (callback OOB)

### C) Injeção em database

Sinais:

- quebra com caracteres de query
- diferenciação true/false
- delays time-based
- erros de parser de banco

## Passo 3 — Causa técnica da quebra

Formular hipótese testável:

- qual método/função recebe o input
- qual parser/engine processa o valor
- onde faltou validação/sanitização/encoding

Exemplos canônicos:

- `dest=safeapp.com@` -> parser de URL antes de chamada HTTP (SSRF primitive)
- `q=rs0n"` -> quebra de query SQL/NoSQL
- `user=<b>...</b>` -> renderização client-side sem escape

## Passo 4 — Weaponização com impacto

Converter primitive em exploit:

- SSRF -> acesso interno/metadata
- SQLi -> exfiltração ou auth bypass
- XSS -> ação em nome da vítima / chain de ATO
- command/code injection -> RCE
- SSTI -> execução remota

Erro isolado sem impacto não é finding final.

## Mapa de sinks por linguagem

### Node.js

- command: `child_process.exec*`, `spawn` com shell
- code: `eval`, `Function`
- SSRF: `axios.get`, `fetch`, `http.request`
- SSTI: render de template com input controlado
- SSPP: merges profundos inseguros
- file/path: `fs.readFile*`, `res.sendFile`

### Python

- command: `os.system`, `subprocess.*(shell=True)`
- code: `eval`, `exec`
- DB: `.execute()` com concatenação
- SSTI: `render_template_string`
- SSRF: `requests.get(user_input)`
- deserialization: `pickle.loads`, `yaml.load` sem safe loader

### PHP

- command: `exec`, `system`, `shell_exec`, `passthru`
- code: `eval`
- DB: query concatenada sem prepared statements
- include: `include`, `require` com input controlável
- deserialization: `unserialize`

### Java

- command: `Runtime.getRuntime().exec`, `ProcessBuilder`
- code: `ScriptEngineManager().eval`
- DB: `Statement.execute*` sem `PreparedStatement`
- SSRF: `URL(user_input).openConnection`
- deserialization: `ObjectInputStream.readObject`

## Playbook por família

### Client-side

Fluxo base:

1. refletir input
2. escalar para HTML injection
3. escalar para execução JS
4. validar vetor de entrega (stored/reflected/DOM)

Cobertura adicional:

- CSPP
- CSTI
- `postMessage` flaws
- DOM open redirect

### Server-side

Fluxo base:

1. provocar quebra backend
2. mapear sink provável
3. testar payloads por classe:
   - command injection
   - SSRF
   - SSTI
   - deserialization
   - file traversal/inclusion

Para casos cegos, validar OOB.

### Database

Cobrir SQLi e NoSQLi:

- error-based
- boolean-based
- time-based
- blind extraction

Ferramentas:

- `sqlmap` para aceleração/validação
- testes manuais para confirmar impacto real

## Integração com skills e references

- usar `.cursor/skills/ctf-web/SKILL.md` para payloads e bypass avançado
- usar `bug-reaper-main/references/vulnerabilities/` para critérios de reportabilidade

## Critério de aceite interno

Uma injeção só é `Confirmed` quando existe:

1. input controlado pelo atacante
2. caminho até sink perigoso
3. bypass de defesas relevantes
4. impacto reproduzível com PoC

Sem isso, manter como `Theoretical` ou descartar.
