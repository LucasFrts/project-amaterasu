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
