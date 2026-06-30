import { useEffect, useMemo, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow'
import 'reactflow/dist/style.css'
import { fetchGraph, fetchTarget, openEventStream, postDirective } from '../api'
import { applyEvent, filterInfraNodes, reduceRuntime, RUNTIME0 } from '../graph/patch'
import { layoutGraph } from '../graph/layout'
import NodeCard, { NODE_STYLE } from './nodes/NodeCard'
import MapStatusBar from './MapStatusBar'
import SteerForm from './SteerForm'

const nodeTypes = { card: NodeCard }
const TYPES = Object.keys(NODE_STYLE)

export default function MapView({ apex }) {
  const [graph, setGraph] = useState({ nodes: [], edges: [] })
  const [runtime, setRuntime] = useState(RUNTIME0)
  const [mode, setMode] = useState('dag')
  const [hidden, setHidden] = useState(() => new Set())
  const [selected, setSelected] = useState(null)

  useEffect(() => {
    setRuntime(RUNTIME0)
    fetchGraph(apex).then((g) => setGraph(filterInfraNodes(g)))
    // Seed the status bar from persisted state so it's right before the first event.
    fetchTarget(apex).then((t) =>
      setRuntime((r) => ({ ...r, status: t.status || r.status, phase: t.phase || r.phase }))
    ).catch(() => {})
    const ws = openEventStream(apex, (ev) => {
      setGraph((g) => applyEvent(g, ev))
      setRuntime((r) => reduceRuntime(r, ev))
    })
    return () => ws.close()
  }, [apex])

  const view = useMemo(() => {
    const filtered = {
      nodes: graph.nodes
        .filter((n) => !hidden.has(n.type))
        .map((n) => (n.type === 'host' && n.host === runtime.activeHost ? { ...n, active: true } : n)),
      edges: graph.edges,
    }
    const ids = new Set(filtered.nodes.map((n) => n.id))
    filtered.edges = filtered.edges.filter((e) => ids.has(e.source) && ids.has(e.target))
    return layoutGraph(filtered, mode)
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
      {selected && (
        <aside className="absolute top-0 right-0 h-full w-80 bg-slate-900/95 border-l border-slate-800 p-4 overflow-auto text-sm">
          <button onClick={() => setSelected(null)} className="text-cyan-400 text-xs mb-2">close ✕</button>
          <h3 className="font-semibold text-slate-200">{selected.type}</h3>
          {selected.host && <p className="text-slate-400">{selected.host}</p>}
          <pre className="mt-2 whitespace-pre-wrap text-slate-300 text-xs">
            {JSON.stringify(selected.data, null, 2)}
          </pre>
          {selected.host && (
            <SteerForm apex={apex} seedHost={selected.host} sourceNode={selected.id} onSubmit={postDirective} />
          )}
        </aside>
      )}
    </div>
  )
}
