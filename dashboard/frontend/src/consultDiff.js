// Pure comparison helpers for a merged consult pair (DeepSeek vs Fable).
export function consultDiff(pair) {
  const ds = (pair && pair.deepseek && pair.deepseek.advice) || {}
  const fb = (pair && pair.fable && pair.fable.advice) || {}
  const fableStatus = (pair && pair.fable && pair.fable.status) || 'pending'
  const ready = fableStatus === 'ok'

  const dsConf = typeof ds.confidence === 'number' ? ds.confidence : null
  const fbConf = typeof fb.confidence === 'number' ? fb.confidence : null
  const confidenceDelta =
    ready && dsConf !== null && fbConf !== null ? fbConf - dsConf : null

  const dsProbe = (ds.next_probe && ds.next_probe.request) || ''
  const fbProbe = (fb.next_probe && fb.next_probe.request) || ''
  const nextProbeDiffers = ready && !!dsProbe && !!fbProbe && dsProbe !== fbProbe

  return { confidenceDelta, nextProbeDiffers, fableStatus }
}
