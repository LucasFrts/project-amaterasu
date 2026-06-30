import { useState } from 'react'

export default function SteerForm({ apex, seedHost, sourceNode, onSubmit }) {
  const [vulnClass, setVulnClass] = useState('')
  const [hint, setHint] = useState('')
  const [queued, setQueued] = useState(false)
  const [err, setErr] = useState(null)

  async function submit() {
    setErr(null)
    try {
      await onSubmit(apex, { seed_host: seedHost, vuln_class: vulnClass || undefined,
                             hint: hint || undefined, source_node: sourceNode })
      setQueued(true)
    } catch (e) { setErr(String(e)) }
  }

  if (queued) return <p className="text-emerald-400 text-xs mt-3">Directive queued ✓ (drains next hunt phase)</p>
  return (
    <div className="mt-3 border-t border-slate-800 pt-3 space-y-2">
      <p className="text-slate-400 text-xs">Steer hunt on <span className="text-slate-200">{seedHost}</span></p>
      <input className="w-full bg-slate-800 rounded px-2 py-1 text-xs" placeholder="vuln class (e.g. ssti)"
             value={vulnClass} onChange={(e) => setVulnClass(e.target.value)} />
      <input className="w-full bg-slate-800 rounded px-2 py-1 text-xs" placeholder="hint (optional)"
             value={hint} onChange={(e) => setHint(e.target.value)} />
      <button onClick={submit} className="text-xs px-3 py-1 bg-cyan-700 rounded">Steer →</button>
      {err && <p className="text-red-400 text-xs">{err}</p>}
    </div>
  )
}
