import { useState } from 'react'
import Overview from './screens/Overview'

function App() {
  const [selected, setSelected] = useState(null)

  return <Overview onSelect={setSelected} />
}

export default App
