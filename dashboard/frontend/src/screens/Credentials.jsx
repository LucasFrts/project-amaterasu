import { useEffect, useState } from 'react'
import { fetchCredentials, saveCredentials } from '../api'

const EMPTY = { label: '', username: '', password: '', note: '' }

export default function Credentials({ apex }) {
  const [users, setUsers] = useState([])
  const [status, setStatus] = useState('')

  useEffect(() => {
    fetchCredentials(apex).then((c) => setUsers(c.users.length ? c.users : [{ ...EMPTY }, { ...EMPTY }]))
  }, [apex])

  const update = (i, key, val) =>
    setUsers(users.map((u, j) => (j === i ? { ...u, [key]: val } : u)))
  const addUser = () => setUsers([...users, { ...EMPTY }])
  const removeUser = (i) => setUsers(users.filter((_, j) => j !== i))
  const save = () =>
    saveCredentials(apex, { users })
      .then(() => setStatus('saved'))
      .catch((e) => setStatus(String(e.message || e)))

  return (
    <div className="p-4">
      <h2 className="text-slate-200 mb-2">Credentials ({apex})</h2>
      <p className="text-slate-500 text-sm mb-4">Operator-local vault (≥2 users). Plaintext, gitignored, seeds assisted capture.</p>
      <table className="w-full text-sm">
        <thead className="text-slate-400">
          <tr><th>Label</th><th>Username</th><th>Password</th><th>Note</th><th /></tr>
        </thead>
        <tbody>
          {users.map((u, i) => (
            <tr key={i}>
              {['label', 'username', 'password', 'note'].map((k) => (
                <td key={k}>
                  <input value={u[k]} onChange={(e) => update(i, k, e.target.value)}
                         className="bg-slate-900 border border-slate-700 px-2 py-1 w-full" />
                </td>
              ))}
              <td><button onClick={() => removeUser(i)} className="text-red-400">✕</button></td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex gap-4 mt-3">
        <button onClick={addUser} className="text-cyan-400">+ user</button>
        <button onClick={save} className="text-green-400">Save</button>
        <span className="text-slate-400">{status}</span>
      </div>
    </div>
  )
}
