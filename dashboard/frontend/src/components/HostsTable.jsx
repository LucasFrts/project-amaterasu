import StatusPill from './StatusPill'

export default function HostsTable({ subdomains }) {
  return (
    <table className="w-full text-sm">
      <thead className="text-slate-400 text-left">
        <tr>
          <th className="py-2">Host</th><th>Tier</th><th>Tech</th><th>Phase</th><th>Status</th>
        </tr>
      </thead>
      <tbody>
        {subdomains.map((s) => (
          <tr key={s.host} className="border-t border-slate-800">
            <td className="py-2">{s.host}</td>
            <td>{s.tier}</td>
            <td>{(s.tech || []).join(', ')}</td>
            <td>{s.phase || '—'}</td>
            <td>{s.status ? <StatusPill status={s.status} /> : '—'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
