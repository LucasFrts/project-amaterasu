import { useMemo, useState } from 'react'
import { buildFlowModel } from '../flow/model'
import { semanticLabel } from './nodes/NodeCard'
import DetailPanel from './DetailPanel'

const LANE_H = 56
const TOP = 28
const LEFT = 120

// glyph: {shape, r, fill} per type. heartbeat never reaches here.
const GLYPH = {
  tool_run:  { fill: '#38bdf8', r: 4 },
  tool_call: { fill: '#0369a1', r: 1.6 },
  llm_call:  { fill: '#7c3aed', r: 3 },
  reasoning: { fill: '#a78bfa', r: 3 },
  consult:   { fill: '#f59e0b', r: 4 },
  decision:  { fill: '#22d3ee', r: 4 },
  finding:   { fill: '#10b981', r: 4 },
  loop_detected: { fill: '#ef4444', r: 4 },
  limit_hit: { fill: '#ef4444', r: 4 },
  directive_consumed: { fill: '#e879f9', r: 3 },
}

export default function FlowView({ apex, events }) {
  const [selected, setSelected] = useState(null)
  const [hover, setHover] = useState(null)
  const model = useMemo(() => buildFlowModel(events), [events])

  const hasPoints = model.lanes.some((l) => l.points.length)
  if (!hasPoints) {
    return <div className="h-[70vh] w-full border border-slate-800 rounded-lg flex items-center justify-center text-slate-500">waiting for activity…</div>
  }

  const height = TOP + model.lanes.length * LANE_H + 16
  const width = LEFT + model.width

  return (
    <div className="h-[70vh] w-full border border-slate-800 rounded-lg relative overflow-auto">
      <svg width={width} height={height} className="block">
        {/* phase bands */}
        {model.phases.map((p, i) => (
          <g key={i}>
            <rect x={LEFT + p.x0} y={TOP} width={Math.max(1, p.x1 - p.x0)} height={height - TOP}
                  fill={i % 2 ? '#0f172a' : '#111c30'} opacity="0.6" />
            <text x={LEFT + p.x0 + 4} y={16} className="fill-slate-500" fontSize="10">{p.phase}</text>
          </g>
        ))}
        {/* lanes */}
        {model.lanes.map((lane, li) => {
          const y = TOP + li * LANE_H + LANE_H / 2
          return (
            <g key={lane.key}>
              <line x1={LEFT} y1={y} x2={width} y2={y} stroke="#1e293b" strokeWidth="1" />
              <text x={8} y={y + 4} fontSize="11"
                    className={lane.active ? 'fill-cyan-300 animate-pulse' : 'fill-slate-400'}>
                {lane.label}
              </text>
              {lane.points.map((pt) => {
                const g = GLYPH[pt.type] || { fill: '#64748b', r: 3 }
                return (
                  <circle key={pt.id} data-testid="flow-point"
                          cx={LEFT + pt.x} cy={y} r={g.r} fill={g.fill}
                          className="cursor-pointer"
                          onMouseEnter={() => setHover({ pt, x: LEFT + pt.x, y })}
                          onMouseLeave={() => setHover(null)}
                          onClick={() => setSelected({ id: pt.id, type: pt.type, host: pt.host, data: pt.detail })} />
                )
              })}
            </g>
          )
        })}
      </svg>
      {hover && (
        <div className="absolute pointer-events-none bg-slate-800 text-slate-100 text-xs rounded px-2 py-1 border border-slate-700"
             style={{ left: hover.x + 8, top: hover.y + 8 }}>
          {semanticLabel(hover.pt.type, hover.pt.host, hover.pt.detail)}
          <span className="text-slate-500"> · {hover.pt.ts}</span>
        </div>
      )}
      <DetailPanel selected={selected} apex={apex} onClose={() => setSelected(null)} />
    </div>
  )
}
