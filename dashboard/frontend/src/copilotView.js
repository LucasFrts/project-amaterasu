// Pure view helper for the co-pilot snapshot (live surface + advisory cards).
export function summarize(snapshot) {
  const surface = (snapshot && snapshot.surface) || []
  const cards = (snapshot && snapshot.cards) || []
  return {
    inScopeCount: surface.filter((s) => s.in_scope).length,
    outScopeCount: surface.filter((s) => !s.in_scope).length,
    cards,
  }
}

// Pure banner label for the current control-lock holder.
export function driverLabel(control) {
  const holder = (control && control.holder) || 'operator'
  return holder === 'agent' ? 'AGENT DRIVING — hands off' : 'YOU HAVE CONTROL'
}
