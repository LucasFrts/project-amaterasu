export default function Findings({ subdomains }) {
  const rows = subdomains.flatMap((s) =>
    (s.candidates || []).map((c) => ({ host: s.host, ...c, confirmed: false }))
      .concat((s.confirmed || []).map((c) => ({ host: s.host, ...c, confirmed: true })))
  )
  return (
    <ul className="space-y-2">
      {rows.map((r, i) => (
        <li key={i} className="text-sm bg-slate-900 border border-slate-800 rounded-lg p-3">
          <span className={r.confirmed ? 'text-emerald-400' : 'text-slate-400'}>
            {r.confirmed ? 'CONFIRMED' : 'candidate'}
          </span>{' '}
          <strong>{r.vuln_class}</strong> on {r.host}
          {r.severity && <span className="text-slate-500"> — {r.severity}</span>}
        </li>
      ))}
    </ul>
  )
}
