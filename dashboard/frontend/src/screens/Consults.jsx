import { useEffect, useState } from 'react'
import { fetchConsults } from '../api'
import { consultDiff } from '../consultDiff'

function Advice({ advice }) {
  if (!advice || Object.keys(advice).length === 0)
    return <p className="text-slate-500 italic">no advice</p>
  return (
    <div className="text-sm space-y-2">
      {advice.assessment && <p><span className="text-slate-400">assessment:</span> {advice.assessment}</p>}
      {typeof advice.confidence === 'number' && <p><span className="text-slate-400">confidence:</span> {advice.confidence}</p>}
      {advice.next_probe && advice.next_probe.request && (
        <pre className="bg-slate-900 p-2 rounded overflow-x-auto">{advice.next_probe.request}</pre>
      )}
      {advice.stop_if && <p><span className="text-slate-400">stop_if:</span> {advice.stop_if}</p>}
    </div>
  )
}

function Reasoning({ text }) {
  const [open, setOpen] = useState(false)
  if (!text) return null
  return (
    <div className="mt-2">
      <button onClick={() => setOpen(!open)} className="text-cyan-400 text-xs">
        {open ? 'hide' : 'show'} reasoning
      </button>
      {open && <pre className="mt-1 text-xs text-slate-400 whitespace-pre-wrap">{text}</pre>}
    </div>
  )
}

export default function Consults({ apex }) {
  const [pairs, setPairs] = useState([])
  useEffect(() => {
    const load = () => fetchConsults(apex).then(setPairs).catch(() => {})
    load()
    const id = setInterval(load, 4000)
    return () => clearInterval(id)
  }, [apex])

  if (pairs.length === 0)
    return <p className="p-4 text-slate-400">No consults recorded. Run with <code>--consult-shadow</code> to compare seniors.</p>

  return (
    <div className="space-y-4">
      {pairs.map((p) => {
        const d = consultDiff(p)
        return (
          <div key={p.consult_id} className="border border-slate-800 rounded p-4">
            <div className="flex items-center gap-3 mb-3 text-sm">
              <span className="text-cyan-400">{p.host}</span>
              <span className="text-slate-500">{p.vuln_class}</span>
              {p.request && p.request.reason && <span className="text-slate-500">reason: {p.request.reason}</span>}
              {d.confidenceDelta !== null && <span className="text-amber-400">Δconf {d.confidenceDelta.toFixed(2)}</span>}
              {d.nextProbeDiffers && <span className="text-amber-400">next_probe differs</span>}
            </div>
            {p.request && (
              <div className="text-xs text-slate-400 mb-3">
                <div>signal: {p.request.signal}</div>
                <div>tried: {(p.request.tried || []).join(' · ')}</div>
              </div>
            )}
            <div className="grid grid-cols-2 gap-4">
              <div>
                <h4 className="text-slate-300 mb-1">DeepSeek</h4>
                <Advice advice={p.deepseek && p.deepseek.advice} />
                <Reasoning text={p.deepseek && p.deepseek.reasoning} />
              </div>
              <div>
                <h4 className="text-slate-300 mb-1">Fable {d.fableStatus !== 'ok' && <span className="text-slate-500">({d.fableStatus})</span>}</h4>
                <Advice advice={p.fable && p.fable.advice} />
                <Reasoning text={p.fable && p.fable.reasoning} />
              </div>
            </div>
          </div>
        )
      })}
    </div>
  )
}
