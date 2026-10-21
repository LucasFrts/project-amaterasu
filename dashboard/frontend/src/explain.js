// Pure: turn a selected card/node (+ context) into a human narrative. No React,
// no fetch. All inputs already live in events — nothing is invented.
import { toolRunLabel, findingLabel } from './eventDisplay'

const ROLLUP = new Set(['tool_run', 'tool_call', 'llm_call', 'reasoning'])

// Turn an llm_call's detail.thoughts (per-turn reasoning/text + tool calls)
// into quotes/lines. Missing/empty thoughts is a no-op — never crashes on
// an older event or a provider that doesn't capture reasoning_content.
function pushThoughts(detail, lines, quotes) {
  for (const t of (detail && detail.thoughts) || []) {
    const said = t.reasoning || t.text
    if (said) quotes.push(said)
    for (const tc of t.tool_calls || []) lines.push(`${tc.name}(${tc.args})`)
  }
}

export function explain(node, { neighbors = {}, subEvents } = {}) {
  const d = (node && node.detail) || {}
  const subs = subEvents || node?.subEvents || []
  const headline = headlineFor(node, d)
  const lines = []
  const quotes = []
  let outcome = ''

  // Milestone rollup (Flow phase card): summarize the collapsed sub-events.
  if (subs.length) {
    const tools = subs.filter((e) => ROLLUP.has(e.type))
      .map((e) => (e.detail && (e.detail.tool || e.detail.name || e.detail.model)) || e.type)
    if (tools.length) lines.push(`${tools.length} ações: ${[...new Set(tools)].join(', ')}`)
    const exits = subs.filter((e) => e.detail && e.detail.exit !== undefined && e.detail.exit !== 0)
    if (exits.length) lines.push(`${exits.length} com exit ≠ 0`)
    const reason = [...subs].reverse().find((e) => e.type === 'reasoning' && e.detail && e.detail.summary)
    if (reason) quotes.push(reason.detail.summary)
    const advice = [...subs].reverse().find((e) => e.type === 'consult' && e.detail && (e.detail.advice || e.detail.reason))
    if (advice) quotes.push(advice.detail.advice || advice.detail.reason)
    for (const e of subs) if (e.type === 'llm_call') pushThoughts(e.detail, lines, quotes)
    for (const e of subs) if (e.type === 'triage_batch') {
      const bh = (e.detail && e.detail.batch_hosts) || []
      lines.push(`grupo de triagem: ${bh.length} hosts (${bh.join(', ')})`)
    }
  }

  // Raw Map node: explain position + relation to neighbors.
  const { prev, next, index, count } = neighbors
  if (count) {
    lines.push(`step ${index + 1}/${count}${node.host ? ` em ${node.host}` : ''}${node.phase ? ` (${node.phase})` : ''}`)
    if (prev) lines.push(`depois de: ${prev.label}`)
    if (next) lines.push(`antes de: ${next.label}`)
  }

  // Direct detail for self-contained milestones.
  switch (node?.type) {
    case 'finding':
      outcome = `${d.vuln_class || 'finding'} ${d.confirmed ? '✓ confirmado' : '? não confirmado'}`
      if (d.severity) lines.push(`severidade: ${d.severity}`)
      if (d.url) lines.push(d.url)
      break
    case 'consult':
      if (d.advice) quotes.push(d.advice)
      if (d.reason) lines.push(`motivo: ${d.reason}`)
      break
    case 'decision':
      if (d.reason) lines.push(d.reason)
      break
    case 'tool_run':
      if (d.tool) lines.push(toolRunLabel(d))
      break
    case 'llm_call':
      pushThoughts(d, lines, quotes)
      break
    case 'triage_batch': {
      const bh = d.batch_hosts || []
      lines.push(`grupo de triagem: ${bh.length} hosts (${bh.join(', ')})`)
      break
    }
    default:
      break
  }
  return { headline, lines, quotes, outcome }
}

function headlineFor(node, d) {
  if (!node) return ''
  switch (node.type) {
    case 'phase': return `${capitalize(node.phase || 'fase')} em ${node.host || ''}`.trim()
    case 'host': return node.host || node.label || ''
    case 'recon': return 'Recon iniciado'
    case 'domains': return node.label || 'Domínios listados'
    case 'finding': return findingLabel(d)
    default: return node.label || node.type || ''
  }
}

const capitalize = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s)
