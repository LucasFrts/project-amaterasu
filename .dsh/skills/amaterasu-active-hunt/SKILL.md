---
name: amaterasu-active-hunt
description: Actively hunt leads in parallel — orient with skill+RAG, confirm/expand with the railed arsenal, fan out subagents/workflows, and write findings.
---

# Active hunting with amaterasu

Use this when you hunt a specific lead yourself (instead of, or alongside, the
background pipeline). Stay on one lead until you have a PoC or kill it.

## Orient once, then execute

1. `amaterasu_capabilities(kind="skill", vuln_class="<class>")` to find the
   matching hunt skill; `amaterasu_skill(name)` to load it.
2. `amaterasu_rag(text="<tech + vuln_class>")` once to ground payloads.
3. Then STOP searching — send 2–4 decisive requests and read the full response.

## Confirm / expand a lead

Drive one curated tool instead of hand-crafting every request:

```
amaterasu_arsenal(tool="nuclei|dalfox|ffuf|katana|arjun|linkfinder|byp4xx|
  jwt_tool|interactsh-client|response-differ|sspp-probe|cspt-finder|xsstrike",
  target="https://…", scope=["*.example.com"], args=[...])
```

`sqlmap` is aggressive: pass a `justification` (why this lead needs it); it
runs enumeration-safe and destructive flags are refused. When a tool's output
IS the proof (a nuclei match, an interactsh callback, a response-differ diff,
an sqlmap injectable confirmation), attach it as the finding's `response`,
put the marker in `proof_note`, and name the tool in `evidence_tool`.

## Fan out in parallel (multi-agent)

For several independent leads (distinct host+class), delegate one lead per
subagent — each uses the same `amaterasu_*` tools for its class:

- `subagent` (fresh child) for an isolated lead with a complete, self-contained
  prompt naming the host, class, scope, and the exact tools to use.
- `workflow` to run many leads through the same orient→probe→report stages with
  a validated result schema.

Never let two workers drive the same apex's background pipeline at once.

## Report a finding

Return ONE confirmed PoC as soon as a single request demonstrates the bug
(SQLi returns extra rows/schema, IDOR returns another user's data, XSS reflects
your payload unescaped, an auth check is bypassed). Include `vuln_class`, `url`,
`poc`, `proof_note`, and the exact `request` + `response`. Kill weak leads
fast: if a lead is dead, say so instead of guessing.
