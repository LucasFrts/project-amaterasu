const COLOR_BY_STATUS = {
  running: 'bg-green-500',
  idle: 'bg-slate-500',
  done: 'bg-blue-500',
  crashed: 'bg-red-500',
  'token-exhausted': 'bg-amber-500',
}

const LABEL_BY_STATUS = {
  running: 'Running',
  idle: 'Idle',
  done: 'Done',
  crashed: 'Crashed',
  'token-exhausted': 'Token limit',
}

export default function StatusPill({ status, label: labelOverride }) {
  const color = COLOR_BY_STATUS[status] || 'bg-slate-500'
  const label = labelOverride || LABEL_BY_STATUS[status] || status
  return (
    <span className="inline-flex items-center gap-2 text-sm">
      <span data-testid="status-pill" className={`h-2.5 w-2.5 rounded-full ${color}`} />
      {label}
    </span>
  )
}
