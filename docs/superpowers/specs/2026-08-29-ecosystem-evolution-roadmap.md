# amaterasu ecosystem evolution — roadmap map

**Date:** 2026-08-29
**Status:** scoping doc — NOT an implementation spec. Each group below gets its
own spec + plan later, in whatever order is chosen.

## Context

Lucas dropped 8 raw evolution ideas across two messages (2026-07-27,
2026-08-28). They span independent subsystems, so per superpowers:brainstorming
this gets decomposed before any one item is spec'd. This doc is that
decomposition: 4 groups, each with an objective, the impact it's chasing, and
the original items it absorbs. No technical approach is picked yet.

## Group A — Recon/enum data quality

**Objective:** Make the recon layer produce richer, more organized signal per
host — not just "is it up" but a categorized picture of the surface (status
codes, screenshots, candidate dork hits) that downstream triage/hunt can act
on directly instead of re-deriving.

**Desired impact:** Less wasted hunt budget on dead/uninteresting endpoints,
faster triage-to-candidate path, more surface found per target (dorking finds
things live crawling doesn't).

**Items mapped:**
- Validar implementação do aquatone — screenshot + HTTP status categorization
  (200/500/400/404/403 buckets) organizado por host.
- Validar otimizações de ferramentas como nmap — tuning de velocidade/precisão
  do scan que já roda hoje.
- Google dorking aplicado ao contexto de um programa — achar candidatos de
  exploração num alvo que recon ativo não pega.

## Group B — CVE-driven quick wins

**Objective:** Decide whether a dedicated CVE-lookup MCP replaces (or
complements) the current RAG-based CVE search, to get faster/more precise
version→CVE→PoC matching.

**Desired impact:** Higher hit-rate on "this exact stack version has a known
CVE" quick wins, without the RAG's retrieval fuzziness or corpus staleness.

**Items mapped:**
- Verificar se é possível integrar um MCP pra consultar CVEs (batendo
  sistema/versão → CVE) pra quickwins, potencialmente removendo a busca de CVE
  via RAG.

## Group C — Offensive arsenal integration depth

**Objective:** Tighten how nmap, nuclei, metasploit, and CrackMapExec (CME)
compose together for web verification/documentation — right now they're
separate tools in the arsenal catalog; the question is whether their outputs
should chain (e.g. nmap service fingerprint → nuclei template selection →
metasploit module suggestion) instead of running independently.

**Desired impact:** Less manual/LLM judgment stitching tool outputs together;
faster path from "service identified" to "known exploit attempted."

**Items mapped:**
- Verificar como integrar melhor nmap, nuclei, metasploit, CME pra
  documentação e verificação web.

## Group D — Strategic direction: amaterasu as a hackbot toolkit

**Objective:** Step back from individual tool integrations and decide what
amaterasu is evolving *into* — an "agent-bot toolkit" that composes existing
pipelines (recon → triage → hunt → validate) as reusable building blocks for
a more autonomous, steroid-hackbot-style system, rather than a fixed
bug-bounty pipeline. Includes surveying what other frameworks already do here
so amaterasu doesn't reinvent solved problems, and evaluating the DeepSeek
harness specifically as a possible execution/orchestration layer.

**Desired impact:** A clear answer to "what should amaterasu NOT try to be"
and "which existing pieces (blackboard, scope gate, dispatch, consult tier)
already are the toolkit" — this gates how much new integration work in
Groups A/B/C is worth doing vs. reusing what exists.

**Items mapped:**
- Verificar integração com o DeepSeek harness.
- Mapear outros frameworks (o que já resolvem, onde amaterasu pode aproveitar
  em vez de reconstruir).
- Verificar evolução do amaterasu pra toolkit de agent-bot — como integrar o
  que já existe pra aproveitar pipelines e decidir foco pra permitir algo mais
  "hackbot com esteroides".

## Open question (not resolved by this doc)

Group D genuinely gates the other three: if amaterasu is repositioning as a
general agent-bot toolkit, Groups A/B/C's integrations might be built as
composable capabilities rather than pipeline-specific features. This doc
does NOT decide execution order — that's the next conversation, per group,
when each one gets its own spec.

## Next step

Pick which group gets a real spec first (or confirm an order for all four).
Each group's spec follows the normal architectural brainstorming path:
clarifying questions → approaches → design → written spec → plan.
