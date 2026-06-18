import { useState } from 'react'
import Overview from './screens/Overview'
import TargetDetail from './screens/TargetDetail'

function App() {
  const [selected, setSelected] = useState(null)

  return selected
    ? <TargetDetail apex={selected} onBack={() => setSelected(null)} />
    : <Overview onSelect={setSelected} />
}

export default App
