# Design: amaterasu TUI cockpit — redesign

**Data:** 2026-10-23
**Estado:** aprovado pelo operador (pendente de plano)
**Substitui:** o dashboard web (`dashboard/`), que será removido ao final

---

## 1. Intenção e o porquê

O amaterasu ficou complexo demais para o operador segurar na cabeça. Durante um
hunt ao vivo ele **assiste** — não dirige. Três momentos o fazem prestar atenção:

1. apareceu um finding;
2. um agente travou;
3. "parece bugado" — e ele não consegue distinguir *travado* de *lento* de *quebrado*.

Hoje, para resolver (2) e (3), o operador **abre uma sessão do Claude e pede para
analisar `events.jsonl`, `state.json` e os logs**. Esse é o problema central: a
evidência necessária já está escrita em disco, mas o TUI não a mostra.

A auditoria do TUI atual confirma: **58 tipos de evento são emitidos, 3 são
renderizados** (`tool_run`, `reasoning`, `finding`). Mais quatro (`consult`,
`hypothesis`, `pivot`, `host_abandoned`) aparecem só como um banner de uma linha
que o próximo evento sobrescreve. O resto — veredictos do oráculo da bateria, a
teoria do estrategista, negações do scope gate, o motivo de morte de cada lead,
loops detectados, ferramentas degradadas, saúde de egress — é descartado.

O TUI não é um painel de controle. **É um instrumento de diagnóstico para um
sistema que excedeu a capacidade de inspeção manual do seu operador.**

---

## 2. Objetivos, não-objetivos, anti-objetivos

### Objetivos

- **G1.** Responder "travou?" numa olhada, sem navegar. Estado de vida sempre visível.
- **G2.** Responder "por quê?" sem sair do TUI — narrativa em português e chat sobre o run.
- **G3.** Expor a inteligência que o run já produz: teoria do alvo, apostas, evidências, veredictos.
- **G4.** Tornar o fluxo multi-agente visível — quem gerou quem, quem roda em paralelo.
- **G5.** Parar de travar a UI: o poll atual consome ~106 ms de um tick de 300 ms e cresce linearmente.
- **G6.** Substituir o dashboard web integralmente, e então removê-lo.

### Não-objetivos

- **N1.** Não é um console de comando. Dirigir existe, mas não é o centro da tela.
- **N2.** Não substitui o relatório final (`report`). É observação ao vivo e post-mortem, não entrega.
- **N3.** Não captura HTTP cru de probe (o "Phase 2" adiado no `agent/tui/README.md`) — fica fora deste escopo.
- **N4.** Não muda o pipeline de hunt. Nenhuma fase nova, nenhuma mudança de **lógica** no `orchestrator.py`. **Adições de telemetria são explicitamente permitidas e necessárias** — ver §5.1.
- **N5.** Não é multiusuário nem remoto. Um operador, um terminal, uma máquina.

### Anti-objetivos (fracassos mesmo se funcionar tecnicamente)

- **A1.** **Mostrar um estado que é mentira.** Um agente morto renderizado como "rodando"
  é pior que não mostrar nada — destrói a confiança que é a razão de existir desta tela.
  Todo estado de vida é **calculado** da idade do último evento, nunca armazenado.
- **A2.** **Um chat que alucina sobre o run.** Toda resposta cita quantos eventos
  embasaram e permite abrir quais. Sem citação, não responde.
- **A3.** **O LLM contornar os portões determinísticos.** O chat pode propor ações;
  nunca executa. Scope gate, ROE e confirmação humana permanecem intactos.
- **A4.** **Queimar token enquanto o operador só assiste.** A narrativa é determinística
  e custa zero. LLM só no chat e num resumo periódico opcional.
- **A5.** Ficar bonito e continuar escondendo o que importa.

---

## 3. Restrições

- **Textual (Python).** O TUI atual já é Textual; 54/54 testes passam. Manter.
- **Filosofia do repo:** código determinístico onde for possível; LLM só onde há
  julgamento genuíno. Dependências injetáveis para que `--mock` e os testes
  continuem honestos. Ver `CLAUDE.md`, "Design Philosophy".
- **Read-mostly.** O TUI anexa a `targets/<apex>/events.jsonl`; não é o dono do run.
  Steering continua passando por `copilot_control.py` e `directives.jsonl`.
- **Sem protocolo novo.** Nenhum canal de controle novo entre TUI e orchestrator.
- **Provider já existe.** O chat usa o `LLMProvider` Protocol de `agent/provider.py`
  (DeepSeek por padrão, `FakeProvider` nos testes).
- **Terminal real.** Deve funcionar a partir de 40 colunas; degradar, nunca quebrar.
- **Disciplina de teste.** Testes com injeção de dependência, como o `agent/tui/tests/` atual.

### O que se mantém do código atual

`datasource.py` (158 LOC — seek por byte-offset, trata linha parcial, correto e
bem testado), `controls.py` (27 LOC, pass-through correto), `picker.py`,
`thinking.py` (padrão de função pura; precisa de mais renderizadores),
`__main__.py`. **`app.py` (333 LOC) é o único arquivo fraco** — view, polling,
layout e ações numa classe só. É ele que se decompõe.

---

## 4. Estrutura de tela

Layout escolhido pelo operador: **roster persistente à esquerda + painel de
conteúdo à direita** (variante B dos mockups).

```
┌ chrome ────────────────────────────────────────────────────────────────────┐
  amaterasu  stripchat.com · ● hunting · 00:412:07 · $1.84 · 2 findings · egress ok
  recon  fingerprint  triage  battery  cve  [hunt]  auth_hunt  strix  validate  report
├ roster (fixo) ─────────┬ conteúdo (troca por tecla) ───────────────────────┤
  HOSTS                  │  1 Atividade  2 Raciocínio  3 Findings
  ❯▶ api.stripchat.com   │  4 Leads  5 Saúde  6 Custo
   ▶ www.stripchat.com   │
   ◎ cdn.stripchat.com   │  …
   ■ go.stripchat.com    │
   ○ br.stripchat.com    │
                         │
  AGENTES                │
   ▶ hunt·idor      2m   │
   ▶ hunt·ssrf      4m   │
   ■ hunt·xss      14m   │
   ◉ strategist     1m   │
   ○ cve_analyst  done   │
├ status bar (3 zonas fixas) ────────────────────────────────────────────────┤
  ● hunting │ 6 hosts · 4 agentes · 1 travado │ 1-6 view  j/k roster  / busca  ? ajuda
└────────────────────────────────────────────────────────────────────────────┘
```

O roster **nunca sai da tela**. É ele que responde G1 sem navegação.

### Chrome superior

Alvo · estado calculado · tempo decorrido · custo acumulado · contagem de findings ·
saúde de egress. Abaixo, a faixa de fases de `config.PHASES` com a atual destacada.
A faixa trunca com `…` em terminais estreitos; nunca transborda silenciosamente
(bug atual).

### Status bar — contrato de três zonas

Formato fixo, idêntico em todas as views (regra do `tui-design-skill`):

```
<estado> │ <contexto da view> │ <atalhos relevantes>
```

A zona central trunca antes dos atalhos. Atalhos sempre `tecla: descrição`,
acento na tecla, esmaecido na descrição.

---

## 5. Estado de vida calculado (o coração)

Padrão roubado do hcom: `compute_status(entity, now)` deriva estado da idade do
último evento. **Nada de estado armazenado.** Um heartbeat velho vira `stale`,
não uma mentira.

| Glifo | Estado | Regra |
|---|---|---|
| `▶` | ativo | evento há < limiar da fase |
| `◉` | pensando | chamada LLM aberta, sem evento desde o início dela |
| `◎` | iniciando | spawn emitido, nenhum evento próprio ainda |
| `■` | travado | sem evento há > limiar; **sem `hunt_verdict`** (não desistiu — parou) |
| `○` | inativo | terminou (`hunt_verdict` presente) ou host abandonado |

Limiares por fase, não globais (recon é naturalmente lento, hunt não).
Valores iniciais sugeridos, ajustáveis em config: recon 180 s, fingerprint 60 s,
triage 90 s, battery 120 s, cve_analyst 120 s, hunt 240 s, auth_hunt 240 s,
strix_exploit 300 s, validate 180 s, report 120 s.

**A distinção que resolve o problema do operador:** travado (`■`, sem veredicto)
versus terminado (`○`, com veredicto). Hoje os dois são indistinguíveis.

Entradas extras no cálculo, porque um agente pode estar legitimamente ocupado sem
emitir nada: `mcp_retry` em andamento, `llm_call` aberto, watchdog de MCP (90 s)
e de API (120 s) já existentes no código.

### 5.1 Adições obrigatórias de telemetria (aprovado pelo operador)

A revisão do design encontrou um buraco: **os eventos não carregam identidade de
agente.** `EventLog.emit` grava apenas `id/parent/ts/host/phase/type/detail`.
Sem identidade, o roster de AGENTES (§4), as raias por agente (§6.2b) e a contagem
"4 agentes · 1 travado" só poderiam ser sintetizados por heurística de
`(host, phase, lead_key)` — ou seja, um chute, exatamente o que A1 proíbe.

Mesmo problema para `◉ pensando`: `provider.py:_emit_llm_call` dispara **depois**
da resposta. Não existe evento de abertura. Um agente em inferência legítima não
emite nada e cruza o limiar de 240 s virando `■ travado` — a mentira que A1
proíbe, e literalmente a confusão que o operador quer eliminar.

Três adições, **todas aditivas** — nenhuma lógica de pipeline muda:

1. **`agent_id` em todo evento.** Identidade estável por agente despachado,
   propagada de `dispatch.py` / `orchestrator.py` para `telemetry.emit`.
2. **Par `llm_call_start` / `llm_call`** em `provider.py`. O start permite
   distinguir "pensando" de "travado". Caminho quente — manter barato.
3. **`parent` populado de verdade.** Hoje é passado em ~10 pontos, quase todos no
   caminho de `validate`, então a árvore causal (§6.2a) seria uma lista plana.
   Passar `parent` nos despachos de recon, fingerprint, triage, battery, hunt,
   auth_hunt e consultas.

Sem essas três, as views de fluxo multi-agente seriam inferência disfarçada de
fato. Com elas, são leitura direta.

---

## 6. As seis views

### 6.1 Atividade (`1`) — padrão ao abrir

Feed unificado de **todos** os 58 tipos de evento, não só `tool_run`. Uma linha por
evento: hora · agente · tipo · alvo · resultado. Cor apenas no badge, nunca na
linha inteira. Filtro incremental com `/` e destaque do trecho casado; badge
`[casados/carregados]` colorido por tipo de filtro. Tabela com limite de página
(padrão flawz, `TABLE_PAGE_LIMIT`) para que um log de 19 k eventos nunca
materialize inteiro.

### 6.2 Raciocínio (`2`) — quatro modos, tecla `t` cicla

O mesmo dado em eixos diferentes. `↵` em qualquer nó/raia/parágrafo abre o
evento cru que o originou.

**(a) Árvore causal** — hierarquia real derivada do campo `parent` dos eventos,
que `agent/graph.py` já sabe montar e o TUI hoje ignora. Nós expansíveis:
orchestrator → fases → estrategista → agentes de hunt → ferramentas/consultas.
Responde *por que esse agente existe*.

**(b) Raias temporais** — uma linha por agente, tempo correndo para a direita.
Marcadores: `▶` ativo, `▪` tool, `⚠` evidência fraca, `◆` consulta, `■` travado.
Um agente parado vira uma barra vermelha contínua — a trava vira geometria,
legível sem leitura.

**(c) Narrativa (PT-BR)** — ver seção 7.

**(d) Chat** — ver seção 8. Abre com `i`, sobre a narrativa.

### 6.3 Findings (`3`)

Lista + detalhe em popup sobre a lista esmaecida (padrão flawz, não um terceiro
painel permanente). Por finding: classe, host, severidade, estado no 7-Q gate,
evidência, caminho do PoC. Findings confirmados disparam alerta (seção 10).

### 6.4 Leads (`4`) — view nova, alto valor

Cada lead do run e **por que morreu**. Alimentada por `hunt_verdict`
(`outcome`/`reason`/`cut_reason`/`turns_used`/`lead_key`), hoje 100 % invisível.
Colunas: lead · classe · host · turnos usados/máx · veredicto · motivo de corte.
Responde "ele tentou de verdade ou desistiu por orçamento?" — pergunta que hoje
exige ler o log.

### 6.5 Saúde (`5`) — view nova, a resposta a "parece bugado"

Diagnóstico determinístico, sem LLM. Seções:

- **Travados** — toda entidade em `■`, com idade e último evento.
- **Ferramentas** — `tool_degraded`, `disabled_for_run`, `lead_unreachable`, timeouts.
- **Loops** — `loop_detected`, oscilações hunt↔analyst.
- **Portões** — `policy_deny` (scope gate), com ferramenta e categoria. Crítico
  para segurança e hoje invisível.
- **Egress / arsenal** — estado do mesh de egress, saúde do container.
- **MCP** — `mcp_retry`, sessões, falhas de servidor.
- **Orçamento** — `budget_alloc`, `budget_reclaim`, `abandoned`,
  `capped_mid_investigation`.
- **Humano necessário** — `human_needed`, com a string de remediação e **ação
  executável** (ver 6.7).

Esta view é a substituição direta de "peço pro Claude analisar os logs".

### 6.6 Custo (`6`)

`cost_report.analyze_run` já computa `cost_by_phase`, `cost_by_host`, `battery`,
`loop_incidents`, `flows`, `budget.abandoned`, `capped_mid_investigation`,
`phase_fanout` — e o TUI descarta tudo. Mostrar. **Corrigir o bug**: hoje a tela
exibe `len(report['top_calls'])` rotulado como "llm calls", que é o tamanho de uma
lista limitada, não a contagem de chamadas (`app.py:238`). `tool_frequency` hoje
perde contagens e durações; preservar.

### 6.7 Credenciais

Único recurso do dashboard web sem equivalente no TUI. `session_refresh.py:62-65`
emite `human_needed` **crítico** com `reason: token_dead` e uma string de
remediação; hoje o TUI mostra isso como um banner transitório que o próximo
evento apaga, sem forma de agir. Portar a entrada de credenciais
(`dashboard/main.py:83-95`) como um modal acionável a partir de Saúde.

---

## 7. Motor de narrativa (determinístico)

**Decisão (minha):** a narrativa é gerada por **template determinístico por tipo
de evento**, em português, custo zero, instantânea, funciona offline e em
`--mock`. Nenhuma chamada de LLM no caminho de renderização.

Razão: satisfaz A4 (não queimar token enquanto o operador só assiste) e a
filosofia do repo (determinístico onde possível). Também torna a view testável
sem rede.

Forma: módulo novo tipo `agent/tui/narrate.py`, função pura
`narrate(event, context) -> Paragraph | None`, no mesmo padrão de função pura de
`thinking.py`. Um registrador por tipo de evento; tipos sem registrador caem num
formato genérico legível, nunca somem.

A narrativa escreve em **primeira pessoa do agente** ("Peguei o lead…",
"Resultado morno…"), não em terceira pessoa de sistema. É isso que a distingue de
um log. Para um agente travado, a narrativa diz explicitamente o que foi inferido
e com base em quê ("não fala nada há 14 minutos; a última coisa que fez foi…").

**Resumo periódico (opcional, LLM):** um parágrafo a cada N minutos consolidando
tendência ("nos últimos 5 min o estrategista trocou de aposta duas vezes").
Desligável; usa o tier barato (`MODEL_CHEAP`/`DS_FLASH`). Fora do caminho crítico:
se falhar, a narrativa determinística continua inteira.

---

## 8. Chat sobre o run

Abre com `i` dentro de Raciocínio. Lê eventos e estado, responde em português.

**Contexto:** recuperação sobre `events.jsonl` + `state.json`, não o log inteiro
no prompt. Ancorar a seleção de eventos no que está em foco (host selecionado,
agente selecionado, janela de tempo visível).

**Citação obrigatória (A2):** toda resposta declara quantos eventos embasaram e
`↵` abre quais. Uma resposta sem evidência rastreável não é emitida.

**Provider:** `agent/provider.py`. Tier barato por padrão. Custo e latência de
cada resposta aparecem na linha do cabeçalho dela. `FakeProvider` nos testes.

### 8.1 Ações a partir do chat

O operador aprovou que o chat possa agir. **Decisão (minha) sobre a forma:**

1. O chat **nunca executa direto**. Ele emite um **card de ação proposta**.
2. O card nomeia o alvo exato — host, lead, agente, id — porque terminal não tem desfazer.
3. O operador confirma com `↵`. Ações destrutivas exigem modal de confirmação com
   fundo tingido (padrão hcom: maroon antes de matar).
4. A execução passa pelos **mesmos caminhos determinísticos já existentes**:
   `copilot_control.set_holder` (pausa/retoma) e `directives.append_directive`
   (seed host, vuln class, hint). Nenhum canal novo.
5. O **scope gate permanece soberano**. Uma directive para host fora de escopo é
   recusada pelo código, não pelo julgamento do LLM. O chat não tem como contornar.
6. Toda ação originada do chat é registrada em telemetria com autoria explícita.

**Escopo v1 (decidido pelo operador):** exatamente o que os caminhos existentes
já suportam — **pausar, retomar, mandar directive** (host + classe + dica).
Nada mais.

**Fora do v1, deliberadamente:** `abandonar lead` e `reiniciar agente travado`.
A revisão mostrou que nenhum dos dois tem caminho de execução hoje —
`directives.py` aceita só `seed_host`/`vuln_class`/`hint` e `copilot_control` só
liga/desliga o holder. Entregá-los exigiria verbos novos em `directives.py` mais
um dreno correspondente no orchestrator, puxando mudança de orchestrator para
dentro do escopo. Ficam para uma fatia 2, depois que o resto estiver no ar e
provado.

Também fora: qualquer coisa que dispare tráfego de ataque novo diretamente —
continua passando pelo pipeline.

**Latência da pausa.** `pause_wait` só é chamado em limite de fase, e uma onda de
hunt leva minutos. Uma pausa que aparenta não fazer nada por 4 minutos lê como
"travado" — a confusão que este redesign existe para matar. A UI mostra
**"pausa pendente"** com o limite de fase esperado, em vez de fingir que pausou
na hora. Empurrar a checagem para dentro do loop de hunt seria mudança de
orchestrator e está fora do escopo.

### 8.2 Teclas como modificador de risco

Convenção do `tui-design-skill`: minúscula = frequente e pequeno, maiúscula =
raro e perigoso. `p` pausa / `P` mata. Aplicar em todo o keymap.

---

## 9. Correção de performance

Defeito medido contra `targets/stripchat.com/events.jsonl` real (8,4 MB,
18.973 eventos):

```
parse_events:            88,9 ms
cost_report.analyze_run: 16,9 ms
TOTAL por poll:         105,8 ms   (POLL_INTERVAL = 300 ms)
```

Causa: `app.py:162-163` descarta o tailing incremental cuidadoso do
`datasource.py` e re-parseia o arquivo inteiro a cada tick com qualquer evento
novo; depois `_refresh_findings`/`_refresh_hosts`/`_refresh_cost` re-varrem a
lista completa. **35 % do wall-clock bloqueando o render da UI, crescendo linear
com a duração do run.** Acima de ~25 MB o TUI estola.

Correções:

1. **Agregador incremental** — estado derivado (findings, hosts, custo, saúde,
   liveness) dobra os eventos novos num estado corrente. `parse_events` e
   `analyze_run` deixam de rodar por tick.
2. **I/O fora da thread de UI** — `@work(exclusive=True)`, padrão Textual.
3. **Parar o rebuild total das listas** — hoje `view.clear()` + reconstrução de
   200 `ListItem` por poll destrói posição de scroll e seleção a cada evento novo
   (`app.py:194-200`). Append incremental com buffer circular.
4. **Tick só para a view visível** — padrão ID-Spoofer, elimina trabalho e
   cintilação em painéis ocultos.

---

## 10. Alertas (os momentos de "inclinar para frente")

Três gatilhos, e só três, ganham destaque ativo:

1. **Finding confirmado** — alerta persistente no chrome até reconhecido.
2. **Entidade entra em `■` travado** — aparece na zona de estado da status bar
   (`1 travado`) e em Saúde.
3. **`human_needed` crítico** — modal acionável, não banner transitório.

O `notify.py` existente (alertas de desktop) já tem exatamente essa política:
só `human_needed` crítico e findings confirmados escapam para o desktop. Manter
alinhado.

---

## 11. Sistema visual

Do `tui-design-skill` (clonado em
`/tmp/claude-1000/-home-lucas-projects-bug-bounty-amaterasu/6d636e5d-f69d-44ac-a3d5-46e5dd1fc9cf/scratchpad/tuiskill/`;
copiar para `docs/` se o time quiser mantê-lo versionado):

- **Bordas para agrupar, não para cercar.** Sem borda na tela toda (a borda é o
  terminal). Bordas só em popups e modais. Separação por réguas `─`/`╌`,
  indentação e espaço em branco.
- **Espaçamento:** escala `xs=1 / sm=2 / md=4 / lg=6 / xl=8`. Mínimo 1 célula de
  padding dentro de qualquer borda, preferir 2. 1 célula de margem na borda da tela.
- **Cor:** no máximo 3-4 cores visíveis ao mesmo tempo. Papéis, não cores:
  Base / Muted / Accent / Warning / Error / Success. **Nunca colorir a linha
  inteira** — só o badge. **Nunca cor sozinha** — sempre pareada com glifo.
  Respeitar `NO_COLOR` e `TERM=dumb`.
- **Tabela de estilos semântica** (padrão ID-Spoofer): `sPhaseRunning`,
  `sAgentStalled`, `sFindingCritical` — nunca hex no ponto de uso.
- **Tipografia:** negrito = título/selecionado/ativo; esmaecido = dicas, rótulos,
  timestamps; vídeo reverso = foco. Sem itálico.
- **Hierarquia:** exatamente 3-4 níveis por tela (primário / secundário /
  terciário / ambiente).
- **Textual:** arquivo TCSS, não estilo inline. Tokens do tema (`$accent`,
  `$text-muted`, `$surface`, `$warning`, `$error`, `$success`) em vez de hex, para
  adaptar a tema. `reactive` + `watch_*` para estado que dirige render.
  `Binding(..., show=False)` para teclas internas, mantendo o rodapé limpo.
  Testar com `pilot`.
- **Tema:** struct de papéis + flag `--theme`, incluindo o papel `input_empty`
  (texto de busca muda de cor quando nada casa) — detalhe do flawz que vale copiar.

### Estados obrigatórios por painel

Vazio / Carregando / Pronto / Erro / Interativo — todos desenhados. Estado vazio
nomeia uma ação ("Nenhum finding ainda. `5` mostra a saúde do run."). Carregamento
inicial usa esqueleto `░░░░`, não spinner — estrutura se forma. Refresh em
segundo plano mantém o dado visível com indicador discreto no cabeçalho.
**"Never flash."** Spinner reservado para uma única coisa: iniciando.

### Breakpoints

| Largura | Layout |
|---|---|
| < 40 | mensagem "terminal muito estreito" |
| 40-60 | coluna única; roster vira overlay com `tab` |
| 60-100 | roster estreito (clamp 20) + conteúdo |
| 100-140 | layout completo: `(width/3).clamp(20,36)` + `Min(10)` |
| > 140 | painel de contexto extra à direita (teoria do alvo / lead atual / bloqueios — variante C dos mockups) |

Debounce de resize ~50 ms. O TUI atual tem 11 linhas de CSS e **zero**
responsividade (`app.py:82-93`).

---

## 12. Aposentadoria do dashboard web

O operador decidiu: o TUI substitui o dashboard. Ordem **obrigatória**:

1. **Commitar primeiro o trabalho em andamento do dashboard.** A árvore de
   trabalho tem mudanças não commitadas (`Timeline.jsx`, `NodeCard.jsx`,
   `explain.js`, `eventDisplay.js` novo) e um plano
   `2026-10-21-dashboard-event-label-dedup.md`. Nada disso se perde antes de
   qualquer remoção. Decisão do operador.
2. **Portar `explain.js` / `eventDisplay.js` como semente do `narrate.py`.** A
   revisão apontou que `explain.js` pode já ser o registro de prosa por evento
   que §7 pede, e a lógica de rótulo/dedup é reaproveitável. A voz muda
   (primeira pessoa do agente, em português), o mapeamento evento→texto não.
3. TUI atinge paridade, **incluindo entrada de credenciais** (§6.7). Paridade
   cobre também o que o backend serve hoje além de credenciais: leitura de
   arquivos de evidência, o grafo derivado, listagem de alvos e o stream por
   websocket (este último é nativo no TUI, que já faz tail).
4. Remover `dashboard/` (backend + frontend) e suas referências em docs e `CLAUDE.md`.
5. `agent/graph.py` **não** é removido — a árvore causal da view de Raciocínio usa
   a mesma derivação. Verificar o que mais depende dele antes de mexer.

Remoção é tarefa final, depois da paridade verificada — não no começo.

---

## 13. Estrutura de código

Manter: `datasource.py`, `controls.py`, `picker.py`, `__main__.py`,
e a disciplina de teste com injeção.

Decompor `app.py` em widgets por view. Novos módulos esperados (nomes
sugestivos, o implementador decide):

| Módulo | Responsabilidade |
|---|---|
| `aggregate.py` | agregador incremental: eventos → estado derivado |
| `liveness.py` | `compute_status`, limiares por fase |
| `narrate.py` | templates determinísticos PT-BR, funções puras |
| `chat.py` | contexto, citação, cards de ação propostos |
| `theme.py` | tabela de estilos semântica + papéis de tema |
| `views/` | um widget por view (atividade, raciocínio, findings, leads, saúde, custo) |
| `cockpit.tcss` | folha de estilo, breakpoints |

---

## 14. Decisões tomadas por mim (verificar ao ler)

1. **Narrativa determinística, não LLM** — custo zero, offline, testável (§7).
2. **Chat propõe, humano confirma, código executa** — LLM nunca aciona nada
   direto; scope gate soberano (§8.1).
3. **Limiares de trava por fase, não globais** — valores iniciais em §5,
   explicitamente ajustáveis.
4. **Idioma:** textos de interface e narrativa em **português**; tokens técnicos
   (nomes de evento, classes de vuln, nomes de ferramenta) permanecem em inglês,
   como no código. Código, comentários e commits continuam em inglês.
5. **Popup sobre lista esmaecida** para detalhe, em vez de terceiro painel fixo —
   abaixo de 140 colunas não cabe (§6.3).
6. **Remoção do dashboard é a última tarefa**, depois de paridade verificada (§12).
7. **`agent/graph.py` sobrevive** — a árvore causal reusa a derivação.
8. **Resumo periódico por LLM é opcional e desligável**, fora do caminho crítico (§7).
9. **O cockpit funciona em run terminado, não só ao vivo.** O fluxo que ele
   substitui ("abro o Claude e peço pra analisar o `events.jsonl`") costuma
   acontecer *depois* do run. Leads, Custo, Saúde e a narrativa valem tanto em
   post-mortem quanto ao vivo. Consequência: o agregador precisa de **fold frio
   completo** sobre o arquivo inteiro além do tail incremental — e provavelmente
   de um snapshot em disco para não refazer 8,4 MB a cada abertura.
10. **O chat grava em log separado** (`targets/<apex>/cockpit.jsonl`), **não** no
    `events.jsonl` do run. Razão: se o TUI emitisse `llm_call` no log do run, ele
    deixaria de ser read-mostly (§3) e os tokens dele poluiriam o `cost_report` e
    a view de Custo. O custo do chat aparece em Custo, em linha própria e
    rotulada.
11. **Pausa mostra "pausa pendente"** até o próximo limite de fase, em vez de
    fingir efeito imediato (§8.1).

### 14.1 Decisões do operador (não são minhas — foram escolhidas por ele)

- **Telemetria pode mudar**: `agent_id`, `llm_call_start`/`end` e `parent` de
  verdade. Aditivo, sem mexer em lógica de pipeline (§5.1).
- **Ações do chat no v1**: só pausar, retomar e directive. Abandonar lead e
  reiniciar agente ficam para a fatia 2 (§8.1).
- **Dashboard**: commitar o trabalho em andamento primeiro, portar `explain.js`
  como semente do `narrate.py`, remover por último (§12).
- **Layout**: roster persistente + painel de conteúdo (variante B dos mockups).
- **Raciocínio**: árvore e raias são dois eixos do mesmo dado (`t` alterna),
  cadeia de decisão é zoom (`↵`), mais narrativa PT-BR e chat.

---

## 15. Deixado para o implementador

- Composição concreta de widgets e hierarquia TCSS.
- Estrutura de dados do agregador incremental e sua granularidade de invalidação.
- Formato exato de cada template de narrativa (o design fixa a voz: primeira
  pessoa do agente, português, explícita sobre inferência).
- Estratégia de recuperação de contexto do chat (janela, ranking, orçamento de tokens).
- Se os quatro modos de Raciocínio são um widget com toggle ou quatro widgets
  irmãos — a UX é a mesma (`t` cicla).
- Ordem de implementação e fatiamento em tarefas (vai para o plano).
- Se vale extrair `narrate.py` para fora de `tui/` caso o relatório final queira
  reusar a mesma prosa.
