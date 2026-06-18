import { useState } from 'react'
import Overview from './screens/Overview'
import TargetDetail from './screens/TargetDetail'
import Alerts from './screens/Alerts'

function App() {
  const [selected, setSelected] = useState(null)
  const [screen, setScreen] = useState('overview')

  if (selected) return <TargetDetail apex={selected} onBack={() => setSelected(null)} />

  return (
    <div>
      <nav className="flex gap-4 p-4 border-b border-slate-800">
        <button onClick={() => setScreen('overview')} className={screen === 'overview' ? 'text-cyan-400' : 'text-slate-400'}>Overview</button>
        <button onClick={() => setScreen('alerts')} className={screen === 'alerts' ? 'text-cyan-400' : 'text-slate-400'}>Alerts</button>
      </nav>
      {screen === 'overview' && <Overview onSelect={setSelected} />}
      {screen === 'alerts' && <Alerts />}
    </div>
  )
}

export default App
