import { Handle, Position } from 'reactflow'

export const NODE_STYLE = {
  target:       { ring: 'border-fuchsia-500', dot: 'bg-fuchsia-400' },
  host:         { ring: 'border-cyan-500',    dot: 'bg-cyan-400' },
  reasoning:    { ring: 'border-violet-500',  dot: 'bg-violet-400' },
  tool_run:     { ring: 'border-sky-500',     dot: 'bg-sky-400' },
  consult:      { ring: 'border-amber-500',   dot: 'bg-amber-400' },
  finding:      { ring: 'border-emerald-500', dot: 'bg-emerald-400' },
  decision:     { ring: 'border-slate-500',   dot: 'bg-slate-400' },
  phase_change: { ring: 'border-slate-600',   dot: 'bg-slate-500' },
}

function body(type, d) {
  if (type === 'reasoning') return d.summary || 'reasoning'
  if (type === 'tool_run') return `${d.tool || 'tool'} → exit ${d.exit}`
  if (type === 'finding') return `${d.vuln_class || 'finding'}${d.confirmed ? ' ✓' : ' ?'}`
  if (type === 'consult') return `consult: ${d.reason || ''}`
  if (type === 'host' || type === 'target') return undefined
  return type
}

export default function NodeCard({ data }) {
  const { type, host, data: d = {} } = data
  const style = NODE_STYLE[type] || NODE_STYLE.decision
  const text = body(type, d)
  return (
    <div className={`rounded-md border ${style.ring} bg-slate-900/90 px-3 py-2 text-xs max-w-[220px]`}>
      <Handle type="target" position={Position.Top} className="!bg-slate-600" />
      <div className="flex items-center gap-2 font-medium text-slate-200">
        <span className={`h-2 w-2 rounded-full ${style.dot}`} />
        {type === 'host' || type === 'target' ? host || d.label : type}
      </div>
      {text && <div className="mt-1 text-slate-400 line-clamp-3">{text}</div>}
      <Handle type="source" position={Position.Bottom} className="!bg-slate-600" />
    </div>
  )
}
