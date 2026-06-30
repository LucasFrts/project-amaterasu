// Pure: storyline -> deterministic horizontal swimlane positions for ReactFlow.
// x = column index * colW ; y = lane index * laneH. Spine is lane 0; each host
// is its own row. The lane's domain card sits in the column just right of the
// spine, and subsequent phase/milestone cards march further right.
const W = 220, H = 76

export function layoutStoryline(storyline, { colW = 260, laneH = 120 } = {}) {
  const { spine = [], lanes = [], edges = [] } = storyline || {}
  const nodes = []

  spine.forEach((card, i) => {
    nodes.push(mkNode(card, i * colW, 0))
  })

  // lane cards begin in this column; subdomains indent right by their depth so the
  // hierarchy reads as a tree (root domain -> recon -> subdomain -> fingerprint).
  const spineCols = spine.length
  lanes.forEach((lane, li) => {
    const base = spineCols + (lane.depth || 0)
    lane.cards.forEach((card, ci) => {
      nodes.push(mkNode(card, (base + ci) * colW, (li + 1) * laneH))
    })
  })

  const rfEdges = edges.map((e) => {
    const flowing = e.kind === 'sequence' || e.kind === 'fork'
    return {
      id: e.id, source: e.source, target: e.target, animated: flowing,
      style: { stroke: flowing ? '#0ea5e9' : '#334155', ...(flowing ? { strokeDasharray: '4 3' } : {}) },
    }
  })

  return { nodes, edges: rfEdges }
}

function mkNode(card, x, y) {
  return { id: card.id, type: 'card', data: { ...card }, position: { x, y }, width: W, height: H }
}
