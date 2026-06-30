import { useMemo, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow'
import 'reactflow/dist/style.css'
import { buildStoryline } from '../flow/storyline'
import { layoutStoryline } from '../flow/laneLayout'
import NodeCard from './nodes/NodeCard'
import DetailPanel from './DetailPanel'

const nodeTypes = { card: NodeCard }

export default function FlowView({ apex, events }) {
  const [selected, setSelected] = useState(null)
  const story = useMemo(() => buildStoryline(events), [events])
  const view = useMemo(() => layoutStoryline(story), [story])

  if (!story.spine.length && !story.lanes.length) {
    return <div className="h-[70vh] w-full border border-slate-800 rounded-lg flex items-center justify-center text-slate-500">waiting for activity…</div>
  }

  return (
    <div className="h-[70vh] w-full border border-slate-800 rounded-lg relative">
      <ReactFlow nodes={view.nodes} edges={view.edges} nodeTypes={nodeTypes}
                 onNodeClick={(_, n) => setSelected({ ...n.data, id: n.id })} fitView minZoom={0.1}>
        <Background color="#1e293b" gap={20} />
        <MiniMap pannable zoomable className="!bg-slate-900" />
        <Controls />
      </ReactFlow>
      <DetailPanel selected={selected} apex={apex}
                   subEvents={selected?.subEvents}
                   onClose={() => setSelected(null)} />
    </div>
  )
}
