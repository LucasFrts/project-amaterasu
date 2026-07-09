import { useEffect, useState } from 'react'
import { fetchCopilot, fetchCopilotControl, putCopilotControl } from '../api'
import { summarize, driverLabel } from '../copilotView'

export default function Copilot({ apex }) {
  const [snap, setSnap] = useState({ surface: [], cards: [] })
  const [control, setControl] = useState({ holder: 'operator' })
  useEffect(() => {
    const load = () => fetchCopilot(apex).then(setSnap).catch(() => {})
    load()
    const id = setInterval(load, 4000)
    return () => clearInterval(id)
  }, [apex])
  useEffect(() => {
    if (!apex) return
    fetchCopilotControl(apex).then(setControl).catch(() => {})
  }, [apex])

  const v = summarize(snap)
  const flip = (holder) => putCopilotControl(apex, holder).then(setControl).catch(() => {})

  return (
    <div className="p-4">
      <div className={`copilot-banner mb-4 p-3 rounded border ${control.holder === 'agent' ? 'border-amber-500 text-amber-400' : 'border-slate-700 text-slate-200'}`}>
        <b>{driverLabel(control)}</b>
        <button className="ml-4 px-2 py-1 border border-slate-600 rounded text-sm" onClick={() => flip('agent')}>Give control</button>
        <button className="ml-2 px-2 py-1 border border-slate-600 rounded text-sm" onClick={() => flip('operator')}>Take control</button>
      </div>

      <p className="text-slate-400 text-sm mb-4">
        {v.inScopeCount} in-scope · {v.outScopeCount} out-of-scope endpoints observed
      </p>

      <h3 className="text-slate-200 mb-2">Live surface</h3>
      {(snap.surface || []).length === 0 ? (
        <p className="text-slate-500 italic mb-4">No surface captured yet.</p>
      ) : (
        <table className="w-full text-sm mb-6">
          <thead className="text-slate-400">
            <tr><th className="text-left">URL</th><th className="text-left">Method</th><th className="text-left">Scope</th></tr>
          </thead>
          <tbody>
            {snap.surface.map((s, i) => (
              <tr key={i} className="border-t border-slate-800">
                <td className="text-cyan-400">{s.url}</td>
                <td className="text-slate-400">{s.method}</td>
                <td className={s.in_scope ? 'text-green-400' : 'text-red-400'}>
                  {s.in_scope ? 'in-scope' : 'out-of-scope'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h3 className="text-slate-200 mb-2">Suggestions</h3>
      {v.cards.length === 0 ? (
        <p className="text-slate-500 italic">No suggestions yet.</p>
      ) : (
        <ul className="space-y-2">
          {v.cards.map((c, i) => (
            <li key={i} className="border border-slate-800 rounded p-3 text-sm">
              <b className="text-amber-400">{c.vuln_class}</b> — {c.url}
              {c.param ? ` (${c.param})` : ''}
              {c.why && <div className="text-slate-400 mt-1">{c.why}</div>}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
