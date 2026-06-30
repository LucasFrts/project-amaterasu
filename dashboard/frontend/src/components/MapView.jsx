import { useEffect, useMemo, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow'
import 'reactflow/dist/style.css'
import { fetchGraph, fetchTarget, openEventStream } from '../api'
import { applyEvent, filterInfraNodes, reduceRuntime, sequenceEdges, RUNTIME0 } from '../graph/patch'
import { layoutGraph } from '../graph/layout'
import NodeCard, { NODE_STYLE } from './nodes/NodeCard'
import MapStatusBar from './MapStatusBar'
import DetailPanel from './DetailPanel'

const nodeTypes = { card: NodeCard }
const TYPES = Object.keys(NODE_STYLE)
const HIDDEN_BY_DEFAULT = ['llm_call', 'tool_call']

export default function MapView({ apex }) {
  const [graph, setGraph] = useState({ nodes: [], edges: [] })
  const [runtime, setRuntime] = useState(RUNTIME0)
  const [mode, setMode] = useState('dag')
  const [hidden, setHidden] = useState(() => new Set(HIDDEN_BY_DEFAULT))
  const [selected, setSelected] = useState(null)

  useEffect(() => {
    setRuntime(RUNTIME0)
    fetchGraph(apex).then((g) => setGraph(filterInfraNodes(g)))
    fetchTarget(apex).then((t) =>
      setRuntime((r) => ({ ...r, status: t.status || r.status, phase: t.phase || r.phase }))
    ).catch(() => {})
    const ws = openEventStream(apex, (ev) => {
      setGraph((g) => applyEvent(g, ev, apex))
      setRuntime((r) => reduceRuntime(r, ev))
    })
    return () => ws.close()
  }, [apex])

  const view = useMemo(() => {
    const nodes = graph.nodes
      .filter((n) => !hidden.has(n.type))
      .map((n) => (n.type === 'host' && n.host === runtime.activeHost ? { ...n, active: true } : n))
    const ids = new Set(nodes.map((n) => n.id))
    const edges = [...graph.edges, ...sequenceEdges(nodes)]
      .filter((e) => ids.has(e.source) && ids.has(e.target))
    return layoutGraph({ nodes, edges }, mode)
  }, [graph, mode, hidden, runtime.activeHost])

  const toggle = (t) => setHidden((h) => {
    const next = new Set(h); next.has(t) ? next.delete(t) : next.add(t); return next
  })

  return (
    <div className="h-[70vh] w-full border border-slate-800 rounded-lg relative">
      <div className="absolute z-10 top-2 left-2 right-2 flex flex-wrap gap-2 items-center">
        <MapStatusBar runtime={runtime} />
        <span className="flex-1" />
        <button onClick={() => setMode(mode === 'dag' ? 'force' : 'dag')}
                className="text-xs px-2 py-1 bg-slate-800 rounded">
          {mode === 'dag' ? 'Force' : 'DAG'} layout
        </button>
        {TYPES.map((t) => (
          <button key={t} onClick={() => toggle(t)}
                  className={`text-xs px-2 py-1 rounded ${hidden.has(t) ? 'bg-slate-900 text-slate-600' : 'bg-slate-800 text-slate-300'}`}>
            {t}
          </button>
        ))}
      </div>
      <ReactFlow nodes={view.nodes} edges={view.edges} nodeTypes={nodeTypes}
                 onNodeClick={(_, n) => setSelected({ ...n.data, id: n.id })} fitView minZoom={0.1}>
        <Background color="#1e293b" gap={20} />
        <MiniMap pannable zoomable className="!bg-slate-900" />
        <Controls />
      </ReactFlow>
      <DetailPanel selected={selected} apex={apex} onClose={() => setSelected(null)} />
    </div>
  )
}
