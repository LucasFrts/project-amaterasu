import StatusPill from './StatusPill'
import { formatRunStatus } from './runStatus'

// One summary bar for the whole run on the Map: live status, current phase, and
// which host is being worked right now (dot pulses on each heartbeat). Replaces
// the session_start / phase_change / heartbeat cards that used to clutter the graph.
export default function MapStatusBar({ runtime }) {
  const { status = 'idle', phase = 'init', activeHost = null,
          hunted = 0, total = 0, unhunted = 0 } = runtime || {}
  // When done, surface hunted/unhunted coverage instead of a bare "Done" that
  // hides ranked leads the budget never reached (W4).
  const label = status === 'done'
    ? formatRunStatus({ done: true, hunted, total, unhunted })
    : undefined
  return (
    <div className="flex flex-wrap items-center gap-4 bg-slate-900/90 border border-slate-800 rounded-md px-3 py-1.5">
      <StatusPill status={status} label={label} />
      <span className="text-xs text-slate-400">
        phase <span className="text-slate-200 font-medium">{phase}</span>
      </span>
      {activeHost && (
        <span data-testid="active-host" className="text-xs flex items-center gap-1.5 text-slate-300">
          <span className="h-2 w-2 rounded-full bg-cyan-400 animate-pulse" />
          {activeHost}
        </span>
      )}
    </div>
  )
}
