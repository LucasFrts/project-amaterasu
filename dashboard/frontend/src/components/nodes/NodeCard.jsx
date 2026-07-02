import { Handle, Position } from 'reactflow'

export const NODE_STYLE = {
  target:    { ring: 'border-fuchsia-500', dot: 'bg-fuchsia-400' },
  host:      { ring: 'border-cyan-500',    dot: 'bg-cyan-400' },
  reasoning: { ring: 'border-violet-500',  dot: 'bg-violet-400' },
  tool_run:  { ring: 'border-sky-500',     dot: 'bg-sky-400' },
  tool_call: { ring: 'border-sky-800',     dot: 'bg-sky-700' },
  llm_call:  { ring: 'border-violet-700',  dot: 'bg-violet-600' },
  consult:   { ring: 'border-amber-500',   dot: 'bg-amber-400' },
  finding:   { ring: 'border-emerald-500', dot: 'bg-emerald-400' },
  decision:  { ring: 'border-slate-500',   dot: 'bg-slate-400' },
  triage_batch: { ring: 'border-amber-600', dot: 'bg-amber-500' },
}

// Human-readable title per event type. Keep in sync with FlowView tooltips.
export function semanticLabel(type, host, d = {}) {
  switch (type) {
    case 'host':
    case 'target': return host || d.label || ''
    case 'tool_run': return `${d.tool || 'tool'} → exit ${d.exit}`
    case 'tool_call': return `${d.tool || d.name || 'tool call'}`
    case 'llm_call': return `LLM ${d.model || d.phase || 'call'}`
    case 'triage_batch': return `Group triage (${(d.batch_hosts || []).length} hosts)`
    case 'reasoning': return d.summary || 'reasoning'
    case 'decision': return `decision: ${d.summary || d.choice || ''}`.trim()
    case 'consult': return `consult: ${d.reason || ''}`.trim()
    case 'finding': return `${d.vuln_class || 'finding'} ${d.confirmed ? '✓' : '?'}`
    case 'loop_detected': return 'loop detected'
    case 'limit_hit': return 'token limit'
    case 'directive_consumed': return 'directive'
    default: return type
  }
}

export default function NodeCard({ data }) {
  const { type, host, active, data: d = {} } = data
  const style = NODE_STYLE[type] || NODE_STYLE.decision
  const title = data.label || semanticLabel(type, host, d)
  const ring = active ? 'border-cyan-300 shadow-[0_0_0_2px_rgba(34,211,238,0.5)]' : style.ring
  const dot = active ? `${style.dot} animate-pulse` : style.dot
  const isStructural = type === 'host' || type === 'target'
  return (
    <div className={`rounded-md border ${ring} bg-slate-900/90 px-3 py-2 text-xs max-w-[220px]`}>
      <Handle type="target" position={Position.Top} className="!bg-slate-600" />
      <div className="flex items-center gap-2 font-medium text-slate-200">
        <span data-testid="node-dot" className={`h-2 w-2 rounded-full ${dot}`} />
        {title}
      </div>
      {!isStructural && <div className="mt-0.5 text-[10px] uppercase tracking-wide text-slate-500">{type}</div>}
      <Handle type="source" position={Position.Bottom} className="!bg-slate-600" />
    </div>
  )
}
