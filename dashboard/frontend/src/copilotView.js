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
