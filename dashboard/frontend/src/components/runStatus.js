// Run-header status label. A bare "Done" that hides unhunted ranked leads is the
// bug being fixed (W4) — when the run finished with leads left unhunted, the badge
// must say so.
export function formatRunStatus({ done, hunted, total, unhunted }) {
  if (!done) return 'Running'
  if (!unhunted) return 'Done'
  return `Done (${hunted}/${total} hunted, ${unhunted} unhunted)`
}
