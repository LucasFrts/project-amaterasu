import { useEffect, useState } from 'react'
import { fetchTargets } from '../api'
import StatusPill from '../components/StatusPill'

export default function Overview({ onSelect }) {
  const [targets, setTargets] = useState([])
  const [error, setError] = useState(null)

  useEffect(() => {
    fetchTargets().then(setTargets).catch((e) => setError(e.message))
    const interval = setInterval(() => {
      fetchTargets().then(setTargets).catch((e) => setError(e.message))
    }, 5000)
    return () => clearInterval(interval)
  }, [])

  if (error) return <p className="text-red-400 p-6">Error: {error}</p>

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 p-6">
      {targets.map((t) => {
        const pct = t.core_hosts_total
          ? Math.round((t.core_hosts_fingerprinted / t.core_hosts_total) * 100)
          : 0
        return (
          <button
            key={t.name}
            onClick={() => onSelect(t.name)}
            className="text-left bg-slate-900 border border-slate-800 rounded-xl p-4 hover:border-slate-600 transition"
          >
            <div className="flex items-center justify-between mb-2">
              <h3 className="font-semibold text-lg">{t.name}</h3>
              <StatusPill status={t.status} />
            </div>
            <p className="text-sm text-slate-400">phase: {t.phase}</p>
            <p className="text-sm text-slate-400">confirmed: {t.confirmed_count}</p>
            <div className="mt-3 h-1.5 bg-slate-800 rounded-full overflow-hidden">
              <div className="h-full bg-cyan-500" style={{ width: `${pct}%` }} />
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {t.core_hosts_fingerprinted}/{t.core_hosts_total} core hosts fingerprinted
            </p>
          </button>
        )
      })}
    </div>
  )
}
