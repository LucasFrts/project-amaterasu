export default function Tabs({ tabs, active, onChange }) {
  return (
    <div className="flex gap-4 border-b border-slate-800 mb-4">
      {tabs.map((t) => (
        <button
          key={t}
          onClick={() => onChange(t)}
          className={`pb-2 px-1 ${active === t ? 'border-b-2 border-cyan-500 text-white' : 'text-slate-400'}`}
        >
          {t}
        </button>
      ))}
    </div>
  )
}
