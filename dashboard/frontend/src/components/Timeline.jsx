const TYPE_COLOR = {
  decision: 'text-cyan-400', finding: 'text-emerald-400',
  error: 'text-red-400', limit_hit: 'text-amber-400',
  phase_change: 'text-slate-400', heartbeat: 'text-slate-600',
  session_start: 'text-slate-400', session_end: 'text-slate-400',
}

export default function Timeline({ events }) {
  return (
    <ul className="space-y-2">
      {events.map((e, i) => (
        <li key={i} className="text-sm border-l-2 border-slate-800 pl-3">
          <span className="text-slate-500">{e.ts}</span>{' '}
          <span className={TYPE_COLOR[e.type] || 'text-slate-300'}>{e.type}</span>{' '}
          {e.host && <span className="text-slate-400">{e.host}</span>}{' '}
          <span className="text-slate-500">{JSON.stringify(e.detail)}</span>
        </li>
      ))}
    </ul>
  )
}
