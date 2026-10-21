import { Handle, Position } from 'reactflow'
import { getStyle, semanticLabel } from '../../eventDisplay'
export { NODE_STYLE, semanticLabel } from '../../eventDisplay'

export default function NodeCard({ data }) {
  const { type, host, active, data: d = {} } = data
  const style = getStyle(type)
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
