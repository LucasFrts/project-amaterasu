const BASE = 'http://localhost:8000'

export async function fetchTargets() {
  const res = await fetch(`${BASE}/api/targets`)
  if (!res.ok) throw new Error(`fetchTargets failed: ${res.status}`)
  return res.json()
}

export async function fetchTarget(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}`)
  if (!res.ok) throw new Error(`fetchTarget failed: ${res.status}`)
  return res.json()
}

export async function fetchEvents(apex, { since, type } = {}) {
  const params = new URLSearchParams()
  if (since) params.set('since', since)
  if (type) params.set('type', type)
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/events?${params}`)
  if (!res.ok) throw new Error(`fetchEvents failed: ${res.status}`)
  return res.json()
}

// Absolute URL for a tool_run evidence file (result_ref like "evidence/tool_5.txt").
export function evidenceUrl(apex, ref) {
  return `${BASE}/api/targets/${encodeURIComponent(apex)}/evidence/${ref.split('/').map(encodeURIComponent).join('/')}`
}

export async function fetchGraph(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/graph`)
  if (!res.ok) throw new Error(`fetchGraph failed: ${res.status}`)
  return res.json()
}

export async function fetchConsults(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/consults`)
  if (!res.ok) throw new Error(`fetchConsults failed: ${res.status}`)
  return res.json()
}

export async function fetchCopilot(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/copilot`)
  if (!res.ok) throw new Error(`fetchCopilot failed: ${res.status}`)
  return res.json()
}

export async function fetchCopilotControl(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/copilot/control`)
  if (!res.ok) throw new Error(`fetchCopilotControl failed: ${res.status}`)
  return res.json()
}

export async function putCopilotControl(apex, holder) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/copilot/control`, {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ holder }),
  })
  if (!res.ok) throw new Error(`putCopilotControl failed: ${res.status}`)
  return res.json()
}

export async function postDirective(apex, body) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/directives`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  })
  if (!res.ok) throw new Error(`postDirective failed: ${res.status}`)
  return res.json()
}

export async function fetchCredentials(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/credentials`)
  if (!res.ok) throw new Error(`fetchCredentials failed: ${res.status}`)
  return res.json()
}

export async function saveCredentials(apex, creds) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/credentials`, {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(creds),
  })
  if (!res.ok) throw new Error(`saveCredentials failed: ${res.status}`)
  return res.json()
}

export function openEventStream(apex, onEvent) {
  const ws = new WebSocket(`ws://localhost:8000/api/targets/${encodeURIComponent(apex)}/stream`)
  ws.onmessage = (msg) => onEvent(JSON.parse(msg.data))
  return ws
}
