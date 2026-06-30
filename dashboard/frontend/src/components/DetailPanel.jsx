import SteerForm from './SteerForm'
import { postDirective } from '../api'
import { explain } from '../explain'

export default function DetailPanel({ selected, apex, onClose, neighbors, subEvents }) {
  if (!selected) return null
  const { type, host, id } = selected
  const detail = selected.detail ?? selected.data ?? {}
  const node = { type, host, phase: selected.phase, label: selected.label, detail, subEvents: selected.subEvents }
  const { headline, lines, quotes, outcome } = explain(node, { neighbors, subEvents })

  return (
    <aside className="absolute top-0 right-0 h-full w-80 bg-slate-900/95 border-l border-slate-800 p-4 overflow-auto text-sm">
      <button onClick={onClose} className="text-cyan-400 text-xs mb-2">close ✕</button>
      <h3 className="font-semibold text-slate-200">{headline || type}</h3>
      {host && !headline.includes(host) && <p className="text-slate-400 text-xs">{host}</p>}

      {outcome && <p className="mt-2 text-emerald-300">{outcome}</p>}

      {lines.length > 0 && (
        <ul className="mt-2 space-y-1 text-slate-200 text-xs list-none">
          {lines.map((l, i) => <li key={i}>{l}</li>)}
        </ul>
      )}

      {quotes.length > 0 && (
        <div className="mt-3 space-y-1">
          {quotes.map((q, i) => (
            <blockquote key={i} className="border-l-2 border-slate-600 pl-2 text-slate-300 text-xs italic">"{q}"</blockquote>
          ))}
        </div>
      )}

      <details className="mt-3">
        <summary className="text-slate-500 text-xs cursor-pointer">raw</summary>
        <pre className="whitespace-pre-wrap text-slate-400 text-[11px] mt-1">{JSON.stringify(detail, null, 2)}</pre>
      </details>

      {host && <SteerForm apex={apex} seedHost={host} sourceNode={id} onSubmit={postDirective} />}
    </aside>
  )
}
