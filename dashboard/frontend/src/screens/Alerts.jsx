import { useEffect, useState } from 'react'
import { fetchTargets, fetchTarget } from '../api'

export default function Alerts() {
  const [rows, setRows] = useState([])

  useEffect(() => {
    fetchTargets().then(async (targets) => {
      const alerting = targets.filter((t) => ['crashed', 'token-exhausted'].includes(t.status))
      const details = await Promise.all(targets.map((t) => fetchTarget(t.name)))
      const capGapRows = details
        .filter((d) => (d.cap_gaps || []).length > 0)
        .map((d) => ({ name: d.name, kind: 'cap_gap', detail: `${d.cap_gaps.length} host(s) with missed classes` }))
      const statusRows = alerting.map((t) => ({ name: t.name, kind: t.status, detail: `last run ${new Date(t.last_run).toLocaleString()}` }))
      setRows([...statusRows, ...capGapRows])
    })
  }, [])

  if (rows.length === 0) return <p className="p-6 text-slate-400">No alerts.</p>

  return (
    <ul className="p-6 space-y-2">
      {rows.map((r, i) => (
        <li key={i} className="bg-slate-900 border border-red-900/40 rounded-lg p-3 text-sm">
          <strong className="text-red-400">{r.kind}</strong> — {r.name}: {r.detail}
        </li>
      ))}
    </ul>
  )
}
