import { useEffect, useState } from 'react'
import { fetchTarget, fetchEvents, openEventStream } from '../api'
import StatusPill from '../components/StatusPill'
import Tabs from '../components/Tabs'
import HostsTable from '../components/HostsTable'
import Timeline from '../components/Timeline'
import Findings from '../components/Findings'
import MapView from '../components/MapView'
import FlowView from '../components/FlowView'
import Credentials from './Credentials'
import Consults from './Consults'
import Copilot from './Copilot'

export default function TargetDetail({ apex, onBack }) {
  const [target, setTarget] = useState(null)
  const [events, setEvents] = useState([])
  const [tab, setTab] = useState('Hosts')

  useEffect(() => {
    fetchTarget(apex).then(setTarget)
    fetchEvents(apex).then(setEvents)
    const ws = openEventStream(apex, (ev) => setEvents((prev) => [ev, ...prev]))
    return () => ws.close()
  }, [apex])

  if (!target) return <p className="p-6 text-slate-400">Loading…</p>

  return (
    <div className="p-6">
      <button onClick={onBack} className="text-cyan-400 text-sm mb-4">&larr; Overview</button>
      <div className="flex items-center gap-3 mb-6">
        <h2 className="text-2xl font-semibold">{target.name}</h2>
        <StatusPill status={target.status} />
      </div>
      <Tabs tabs={['Hosts', 'Map', 'Flow', 'Logs', 'Findings', 'Consults', 'Co-pilot', 'Credentials']} active={tab} onChange={setTab} />
      {tab === 'Hosts' && <HostsTable subdomains={target.subdomains || []} />}
      {tab === 'Map' && <MapView apex={apex} />}
      {tab === 'Flow' && <FlowView apex={apex} events={events} />}
      {tab === 'Logs' && <Timeline events={events} apex={apex} />}
      {tab === 'Findings' && <Findings subdomains={target.subdomains || []} />}
      {tab === 'Consults' && <Consults apex={apex} />}
      {tab === 'Co-pilot' && <Copilot apex={apex} />}
      {tab === 'Credentials' && <Credentials apex={apex} />}
    </div>
  )
}
