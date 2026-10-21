# Dashboard Event-Display Dedup — Implementation Plan

> **For agentic workers (Haiku-tier):** This is a mechanical extraction. Do the
> tasks in order, run the named tests after each, do not improvise beyond the
> exact edits below. REQUIRED SUB-SKILL: superpowers:executing-plans.

**Goal:** Collapse the event-type→display logic that is duplicated across the
dashboard seam into one shared, deep frontend module (`eventDisplay.js`) that
`NodeCard.jsx`, `Timeline.jsx`, and `explain.js` import — **without changing any
rendered output**. The Python copy in `agent/graph.py` stays separate (different
language); a parity check for it is a flagged follow-up, NOT in scope here.

**Branch:** `feat/cockpit-tui`.

## Why this is a seam worth closing

The same "given an event type (+ its `detail`), how do we show it" decision is
currently made in four places:

| Copy | File | What it derives |
|---|---|---|
| authoritative (Python) | `agent/graph.py:6-24` (`_label`) | the `label` string baked into the batch `/graph` payload |
| live-SSE node title + style | `dashboard/frontend/src/components/nodes/NodeCard.jsx:3-34` (`NODE_STYLE` + `semanticLabel`) | ReactFlow node ring/dot style + title string |
| timeline row color | `dashboard/frontend/src/components/Timeline.jsx:3-11` (`TYPE_COLOR`) | per-type text color of the row's type tag |
| Portuguese narrative | `dashboard/frontend/src/explain.js:51-91` (two switches) | explain headline + narrative lines |

No test pins the Python copy against any JS copy, so they drift silently. The
leverage here is **locality**: one change to how an event type looks should touch
one module, not three. The risk is a **shallow / wrong abstraction** — forcing
four genuinely different concerns (an English title, a color, a node style, a
Portuguese narrative) behind one interface. The design below deliberately
extracts only the shared, language-neutral core and leaves the rest local.

## Divergence found between the JS copies (read this before coding)

I diffed the three JS copies as they stand today. **There is no accidental /
buggy divergence to reconcile** — where two copies overlap, they already agree:

- `tool_run` label is **identical** in NodeCard (`${d.tool || 'tool'} → exit ${d.exit}`)
  and explain.js (`${d.tool} → exit ${d.exit}`, reached only under an `if (d.tool)`
  guard, so the output is the same string). → safe to share verbatim.
- `finding` label is **identical** in NodeCard `semanticLabel` and explain.js
  `headlineFor` (`${d.vuln_class || 'finding'} ${d.confirmed ? '✓' : '?'}`). →
  safe to share verbatim.

The real differences are **intentional, not bugs — preserve them, do not merge them**:

1. **Language split.** `explain.js` is entirely Portuguese-facing ("depois de",
   "ações", "severidade", "✓ confirmado", "grupo de triagem"). `NodeCard.jsx` and
   `Timeline.jsx` are English. A naive single shared label would force one
   language and silently break the other audience. **Decision: the shared module
   speaks English (it replaces the NodeCard/Timeline copies); explain.js keeps its
   Portuguese narrative local and imports only the two language-neutral fragments
   above.**
2. **`triage_batch` has three different forms by design:** NodeCard
   `Group triage (N hosts)` (English, no host list), explain.js
   `grupo de triagem: N hosts (a.x, b.x)` (Portuguese, with host list), graph.py
   `group triage (N hosts)` (lowercase). **Decision: the shared module carries
   only the NodeCard English form. explain.js's Portuguese form stays local and
   is NOT routed through the shared module.** No form "wins"; each audience keeps
   its current string.
3. **`NODE_STYLE` (10 types) and `TYPE_COLOR` (17 types) cover different type
   sets.** The merged registry therefore has entries with only some fields
   present (some have `style`, some only `color`). Callers must keep their exact
   current fallbacks (below). This is fine — a registry entry is allowed to be
   partial.
4. **`Timeline.jsx`'s `Body` switch (lines 77-101) and its sub-components
   (`LlmCall`, `ToolRun`, `ToolCall`, `prettyTool`, `summarize`) are NOT a label
   producer** — they are a rich-JSX renderer of event `detail`, a different
   concern from "the one-line display label". **Decision: `Body` and its helpers
   stay entirely local to Timeline.jsx.** Only `TYPE_COLOR` is extracted from
   Timeline. (Framing this file as a "third label copy" over-counts it: its only
   shared surface is the color map.)

Net: this refactor is behavior-preserving. The shared module is the English
display registry; explain.js borrows two neutral helpers; Timeline donates its
color map and keeps its renderer.

## Module design — `dashboard/frontend/src/eventDisplay.js` (new file)

A **deep module**: a narrow interface (`getStyle`, `getColor`, `semanticLabel`,
two fragment helpers) over one data table that is the single source of truth for
per-type English display metadata. The data table is the implementation detail;
callers never index it directly (except the re-exported `NODE_STYLE` kept for
test back-compat).

Interface the callers actually need (inferred from the three consumers):

- `getStyle(type) -> {ring, dot}` — for NodeCard's node ring/dot. Falls back to
  the `decision` style for unknown types (NodeCard's current behavior).
- `getColor(type) -> string` — for Timeline's type-tag text color. Falls back to
  `'text-slate-300'` (Timeline's current behavior).
- `semanticLabel(type, host, d) -> string` — NodeCard's title string. Falls back
  to `type` for unknown types (NodeCard's current `default`).
- `toolRunLabel(d)` / `findingLabel(d)` — the two language-neutral fragments,
  exported so explain.js can drop its duplicates.
- `NODE_STYLE` — re-exported as a plain `{type: {ring, dot}}` map **only** to keep
  `NodeCard.test.jsx`'s `import ... { NODE_STYLE }` green without editing the test.

Write the file exactly as:

```js
// Single source of truth for per-event-type DISPLAY metadata on the frontend
// (English). This is the dashboard display seam: NodeCard (node title + style)
// and Timeline (row color) consume it directly; explain.js imports only the two
// language-neutral label fragments (it owns its own Portuguese narrative).
//
// The authoritative batch label lives in agent/graph.py:_label (Python) and stays
// separate — see the follow-up note in the plan. Keep in sync with FlowView tooltips.

const DEFAULT_STYLE = { ring: 'border-slate-500', dot: 'bg-slate-400' } // == legacy NODE_STYLE.decision

// Language-neutral fragments (identical across the old JS copies) — also reused by explain.js.
export function toolRunLabel(d = {}) { return `${d.tool || 'tool'} → exit ${d.exit}` }
export function findingLabel(d = {}) { return `${d.vuln_class || 'finding'} ${d.confirmed ? '✓' : '?'}` }

// style = ReactFlow node ring/dot (NodeCard); color = Timeline type-tag text color;
// label = NodeCard node title. A type may define any subset.
export const EVENT_DISPLAY = {
  target:       { style: { ring: 'border-fuchsia-500', dot: 'bg-fuchsia-400' }, label: (d, { host } = {}) => host || d.label || '' },
  host:         { style: { ring: 'border-cyan-500',    dot: 'bg-cyan-400'    }, label: (d, { host } = {}) => host || d.label || '' },
  reasoning:    { style: { ring: 'border-violet-500',  dot: 'bg-violet-400'  }, label: (d) => d.summary || 'reasoning' },
  tool_run:     { style: { ring: 'border-sky-500',     dot: 'bg-sky-400'     }, color: 'text-sky-400',     label: (d) => toolRunLabel(d) },
  tool_call:    { style: { ring: 'border-sky-800',     dot: 'bg-sky-700'     }, color: 'text-indigo-400',  label: (d) => `${d.tool || d.name || 'tool call'}` },
  llm_call:     { style: { ring: 'border-violet-700',  dot: 'bg-violet-600'  }, color: 'text-fuchsia-400', label: (d) => `LLM ${d.model || d.phase || 'call'}` },
  consult:      { style: { ring: 'border-amber-500',   dot: 'bg-amber-400'   }, color: 'text-amber-300',   label: (d) => `consult: ${d.reason || ''}`.trim() },
  finding:      { style: { ring: 'border-emerald-500', dot: 'bg-emerald-400' }, color: 'text-emerald-400', label: (d) => findingLabel(d) },
  decision:     { style: { ring: 'border-slate-500',   dot: 'bg-slate-400'   }, color: 'text-cyan-400',    label: (d) => `decision: ${d.summary || d.choice || ''}`.trim() },
  triage_batch: { style: { ring: 'border-amber-600',   dot: 'bg-amber-500'   },                            label: (d) => `Group triage (${(d.batch_hosts || []).length} hosts)` },
  // color-only types (from Timeline's TYPE_COLOR; no node style). Labels included
  // where NodeCard's old semanticLabel had one, else none (falls back to `type`).
  error:              { color: 'text-red-400' },
  limit_hit:          { color: 'text-amber-400',  label: () => 'token limit' },
  loop_detected:      { color: 'text-amber-400',  label: () => 'loop detected' },
  phase_change:       { color: 'text-violet-400' },
  heartbeat:          { color: 'text-slate-600' },
  session_start:      { color: 'text-slate-400' },
  session_end:        { color: 'text-slate-400' },
  pivot:              { color: 'text-teal-400' },
  hypothesis:         { color: 'text-cyan-300' },
  evidence:           { color: 'text-emerald-300' },
  directive_consumed: { color: 'text-slate-400',  label: () => 'directive' },
}

export function getStyle(type) { return (EVENT_DISPLAY[type] && EVENT_DISPLAY[type].style) || DEFAULT_STYLE }
export function getColor(type) { return (EVENT_DISPLAY[type] && EVENT_DISPLAY[type].color) || 'text-slate-300' }

export function semanticLabel(type, host, d = {}) {
  const e = EVENT_DISPLAY[type]
  return e && e.label ? e.label(d, { host }) : type
}

// Back-compat for NodeCard.test.jsx (`import NodeCard, { NODE_STYLE }`): a plain
// {type: {ring, dot}} map of just the styled types.
export const NODE_STYLE = Object.fromEntries(
  Object.entries(EVENT_DISPLAY).filter(([, v]) => v.style).map(([k, v]) => [k, v.style]),
)
```

> Behavior-preservation checks baked into the above:
> - `getStyle` fallback `DEFAULT_STYLE` is byte-identical to the old
>   `NODE_STYLE.decision`, so NodeCard line 38's `|| NODE_STYLE.decision` is preserved.
> - `semanticLabel` returns `type` for any type without a `label` (phase_change,
>   pivot, hypothesis, evidence, error, session_*, heartbeat) — matching NodeCard's
>   old `default: return type`.
> - All color/style class strings copied verbatim from the originals.

## Tests that must stay green (do not edit them unless a step says to)

Run from `dashboard/frontend/` with the project's vitest runner
(`npm test` / `npx vitest run`). These three touch the changed files:

- `dashboard/frontend/src/components/nodes/NodeCard.test.jsx` — asserts
  `semanticLabel` output (`'nuclei → exit 0'`, `/decision: skip xss/`,
  `/reflected param/`), the active-dot pulse, and crucially
  `import NodeCard, { NODE_STYLE } from './NodeCard'` with
  `NODE_STYLE.llm_call`/`.tool_call` truthy. The `NODE_STYLE` re-export (Task 2)
  keeps this import path valid with **no test edit**.
- `dashboard/frontend/src/components/Timeline.test.jsx` — asserts tool_run /
  tool_call / llm_call / phase_change / heartbeat rendering. Only `TYPE_COLOR` is
  removed; `Body` is untouched, so these stay green.
- `dashboard/frontend/src/explain.test.js` — asserts `tool_run` line
  `nuclei → exit 0`, `finding` outcome, Portuguese narrative. The two fragment
  swaps produce identical strings, so these stay green.

Full suite for regressions: the other listed tests under
`dashboard/frontend/src/**/*.test.{js,jsx}` (e.g. `FlowView`, `MapView`,
`copilotView`) — none import the changed symbols, but run the whole suite once at
the end.

---

### Task 1: Create the shared module (TDD-first)

**File:** Create `dashboard/frontend/src/eventDisplay.js` with the exact source above.

- [ ] Step 1: (optional but preferred) add `dashboard/frontend/src/eventDisplay.test.js`
      asserting the interface before wiring callers: `semanticLabel('tool_run', 'x', {tool:'nuclei', exit:0}) === 'nuclei → exit 0'`;
      `semanticLabel('triage_batch', null, {batch_hosts:['a','b']}) === 'Group triage (2 hosts)'`;
      `semanticLabel('phase_change') === 'phase_change'` (fallback);
      `getStyle('finding').ring === 'border-emerald-500'`;
      `getStyle('nope') === DEFAULT_STYLE` shape (`border-slate-500`);
      `getColor('tool_run') === 'text-sky-400'`; `getColor('nope') === 'text-slate-300'`;
      `NODE_STYLE.llm_call` and `NODE_STYLE.tool_call` truthy.
- [ ] Step 2: Create `eventDisplay.js`. Run the new test → green.
- [ ] Step 3: Commit (`feat(dashboard): add shared eventDisplay module`).

### Task 2: Point `NodeCard.jsx` at the module (delete its two local copies)

**File:** `dashboard/frontend/src/components/nodes/NodeCard.jsx`
(import path to the module: `../../eventDisplay`).

- [ ] Step 1: Delete the local `NODE_STYLE` object (lines **3-14**) and the local
      `semanticLabel` function including its `// keep in sync` comment (lines **16-34**).
- [ ] Step 2: After the `reactflow` import (line 1), add:
      ```js
      import { getStyle, semanticLabel } from '../../eventDisplay'
      export { NODE_STYLE } from '../../eventDisplay'
      ```
      (The re-export keeps `NodeCard.test.jsx`'s `{ NODE_STYLE }` import working.)
- [ ] Step 3: In the component body, change the style lookup (old line **38**)
      from `const style = NODE_STYLE[type] || NODE_STYLE.decision` to
      `const style = getStyle(type)`. Leave line 39
      (`const title = data.label || semanticLabel(type, host, d)`) unchanged — it
      now calls the imported `semanticLabel`. Everything else in the file is unchanged.
- [ ] Step 4: Run `NodeCard.test.jsx` → green. Commit.

### Task 3: Point `Timeline.jsx` at the module (delete `TYPE_COLOR` only)

**File:** `dashboard/frontend/src/components/Timeline.jsx`
(import path: `../eventDisplay`).

- [ ] Step 1: Delete the local `TYPE_COLOR` object (lines **3-11**).
- [ ] Step 2: Add to the imports at the top: `import { getColor } from '../eventDisplay'`.
- [ ] Step 3: In the row render (old line **115**), change
      `<span className={TYPE_COLOR[e.type] || 'text-slate-300'}>{e.type}</span>`
      to `<span className={getColor(e.type)}>{e.type}</span>`.
- [ ] Step 4: **Do NOT touch** `LlmCall`, `prettyTool`, `ToolRun`, `ToolCall`,
      `summarize`, `Body`, or the `Timeline` component itself — the rich renderer
      is a separate concern and stays local.
- [ ] Step 5: Run `Timeline.test.jsx` → green. Commit.

### Task 4: Dedup the two language-neutral fragments in `explain.js`

**File:** `dashboard/frontend/src/explain.js` (import path: `./eventDisplay`).

- [ ] Step 1: Add at the top (after line 2's header comment / before `const ROLLUP`):
      `import { toolRunLabel, findingLabel } from './eventDisplay'`.
- [ ] Step 2: In the `explain` switch `case 'tool_run'` (old line **65**), change
      `if (d.tool) lines.push(`${d.tool} → exit ${d.exit}`)` to
      `if (d.tool) lines.push(toolRunLabel(d))` — keep the `if (d.tool)` guard.
- [ ] Step 3: In `headlineFor` `case 'finding'` (old line **88**), change
      `return `${d.vuln_class || 'finding'} ${d.confirmed ? '✓' : '?'}`` to
      `return findingLabel(d)`.
- [ ] Step 4: **Do NOT touch** the Portuguese strings: the `finding` *outcome*
      (`✓ confirmado` / `? não confirmado`, line **53**), the `triage_batch`
      lines (**36-38**, **70-73**), the neighbors lines (**45-47**), or
      `headlineFor`'s `phase`/`recon`/`domains` cases. These stay local and
      Portuguese by design.
- [ ] Step 5: Run `explain.test.js` → green. Commit.

### Task 5: Full-suite regression + wrap-up

- [ ] Run the full `dashboard/frontend` vitest suite → all green.
- [ ] Grep to confirm the old locals are gone and nothing else referenced them:
      `grep -rn "const NODE_STYLE\|function semanticLabel\|const TYPE_COLOR" dashboard/frontend/src`
      should return nothing (the only `NODE_STYLE` left is the re-export line in
      NodeCard.jsx and the definition in eventDisplay.js).
- [ ] Commit any remaining changes.

## Follow-up (OUT OF SCOPE — flag only, do not implement here)

**Python↔JS parity for `agent/graph.py:_label`.** The Python copy is the
authoritative batch label and cannot import a JS module, so it stays a separate
implementation. Note two things for whoever picks this up:

1. A **string-level** parity test would fail today — Python and JS already differ
   on purpose: `tool_run` is `{tool} [{exit}]` in Python vs `{tool} → exit {exit}`
   in JS, and `triage_batch` is lowercase `group triage` vs `Group triage`.
   Reconciling those strings is a product decision, not a refactor.
2. The cheap, high-value guard is instead a **type-coverage contract test**: a
   fixture listing the canonical event types (ideally derived from the same place
   the orchestrator emits them) asserted against both `agent/graph.py:_label`'s
   handled set and `eventDisplay.js`'s `EVENT_DISPLAY` keys, so that adding a new
   event type to one side without the other fails CI. This catches the real drift
   risk (a type shown by one surface and not the other) without freezing the
   intentional string differences. It would act as an **adapter-level contract**
   across the Python/JS boundary. Recommend doing this as its own small plan.
