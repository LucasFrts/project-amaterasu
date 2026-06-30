import SteerForm from './SteerForm'
import { postDirective } from '../api'

// Preferred field order per type; anything not listed (or unknown type) falls
// back to a JSON dump so nothing is silently hidden.
const FIELD_ORDER = {
  tool_run: ['tool', 'args', 'exit', 'stdout'],
  tool_call: ['tool', 'name', 'args', 'result'],
  llm_call: ['model', 'phase', 'tokens'],
  reasoning: ['summary', 'next_action'],
  decision: ['summary', 'choice', 'reason'],
  consult: ['reason', 'advice'],
  finding: ['vuln_class', 'confirmed', 'severity', 'url'],
}

function fmt(v) {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'object') return JSON.stringify(v)
  const s = String(v)
  return s.length > 280 ? s.slice(0, 280) + '…' : s
}

function Rows({ type, d }) {
  const keys = FIELD_ORDER[type] ? FIELD_ORDER[type].filter((k) => d[k] !== undefined) : []
  if (!keys.length) {
    return <pre className="whitespace-pre-wrap text-slate-300 text-xs">{JSON.stringify(d, null, 2)}</pre>
  }
  return (
    <dl className="mt-2 space-y-1">
      {keys.map((k) => (
        <div key={k} className="grid grid-cols-[80px_1fr] gap-2 text-xs">
          <dt className="text-slate-500">{k}</dt>
          <dd className="text-slate-200 break-words">{fmt(d[k])}</dd>
        </div>
      ))}
    </dl>
  )
}

export default function DetailPanel({ selected, apex, onClose }) {
  if (!selected) return null
  const { type, host, data = {}, id } = selected
  return (
    <aside className="absolute top-0 right-0 h-full w-80 bg-slate-900/95 border-l border-slate-800 p-4 overflow-auto text-sm">
      <button onClick={onClose} className="text-cyan-400 text-xs mb-2">close ✕</button>
      <h3 className="font-semibold text-slate-200">{type}</h3>
      {host && <p className="text-slate-400">{host}</p>}
      <Rows type={type} d={data} />
      {host && <SteerForm apex={apex} seedHost={host} sourceNode={id} onSubmit={postDirective} />}
    </aside>
  )
}
