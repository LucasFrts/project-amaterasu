import { evidenceUrl } from '../api'

const TYPE_COLOR = {
  decision: 'text-cyan-400', finding: 'text-emerald-400',
  error: 'text-red-400', limit_hit: 'text-amber-400', loop_detected: 'text-amber-400',
  phase_change: 'text-violet-400', heartbeat: 'text-slate-600',
  session_start: 'text-slate-400', session_end: 'text-slate-400',
  tool_run: 'text-sky-400', tool_call: 'text-indigo-400', consult: 'text-amber-300',
  llm_call: 'text-fuchsia-400', pivot: 'text-teal-400', hypothesis: 'text-cyan-300',
  evidence: 'text-emerald-300', directive_consumed: 'text-slate-400',
}

// An llm_call: model, token in/out, cost (deepseek reports no cost -> "—"), turns.
function LlmCall({ d }) {
  const tok = (d.input_tokens != null || d.output_tokens != null)
    ? `${d.input_tokens ?? '?'}→${d.output_tokens ?? '?'} tok` : ''
  const cost = d.cost_usd != null ? `$${Number(d.cost_usd).toFixed(4)}` : '—'
  return (
    <span>
      <span className="text-slate-300">{d.model}</span>
      <span className="text-slate-500"> · {tok} · {cost}{d.num_turns ? ` · ${d.num_turns} turns` : ''}</span>
    </span>
  )
}

// mcp__burp__send_http1_request -> "burp · send_http1_request"; shell -> "shell"
function prettyTool(name) {
  if (!name) return 'tool'
  const m = name.match(/^mcp__([^_]+)__(.+)$/)
  return m ? `${m[1]} · ${m[2]}` : name
}

// A tool_run (arsenal CLI tool): tool, exit, command, stderr, evidence link.
function ToolRun({ apex, d }) {
  const failed = d.exit !== 0 || d.ran === false
  return (
    <span>
      <span className="text-slate-300">{d.tool}</span>{' '}
      <span className={failed ? 'text-red-400' : 'text-emerald-400'}>
        exit {d.exit}{d.ran === false ? ' (did not run)' : ''}
      </span>
      {typeof d.stdout_bytes === 'number' && (
        <span className="text-slate-500"> · {d.stdout_bytes}B</span>
      )}
      {d.command && <pre className="text-slate-500 text-[11px] whitespace-pre-wrap mt-0.5">$ {d.command}</pre>}
      {d.stderr_summary && <pre className="text-red-400/80 text-[11px] whitespace-pre-wrap">{d.stderr_summary}</pre>}
      {d.result_ref && apex && (
        <a className="text-sky-500 text-[11px] underline ml-1" href={evidenceUrl(apex, d.result_ref)}
           target="_blank" rel="noreferrer">{d.result_ref}</a>
      )}
    </span>
  )
}

// A tool_call (agent MCP/shell hand, e.g. a Burp request the hunter sent).
function ToolCall({ d }) {
  let args = d.args_summary
  if (args && typeof args === 'object') args = JSON.stringify(args)
  args = (args || '').replace(/^\{?['"]?content['"]?:\s*['"]?/, '').replace(/['"]?\}?$/, '')
  const firstLine = args.split(/\\n|\n/)[0]
  return (
    <span>
      <span className="text-slate-300">{prettyTool(d.tool)}</span>{' '}
      <span className={d.ok ? 'text-emerald-400' : 'text-red-400'}>{d.ok ? 'ok' : 'fail'}</span>
      <span className="text-slate-500"> · {d.duration_ms}ms · {d.result_len}B{d.truncated ? ' (trunc)' : ''}</span>
      {firstLine && <span className="text-slate-400 ml-2 font-mono text-[12px]">{firstLine}</span>}
    </span>
  )
}

function summarize(d) {
  if (!d || typeof d !== 'object') return String(d ?? '')
  return d.summary || d.message || d.reason || d.choice || d.action
    || d.vuln_class || d.verdict || d.marker || JSON.stringify(d)
}

function Body({ type, d, apex }) {
  switch (type) {
    case 'tool_run': return <ToolRun apex={apex} d={d} />
    case 'tool_call': return <ToolCall d={d} />
    case 'llm_call': return <LlmCall d={d} />
    case 'phase_change':
      return <span className="text-violet-300">{d.old} → <b>{d.new}</b></span>
    case 'finding':
      return <span className="text-emerald-300">{d.severity ? `[${d.severity}] ` : ''}{summarize(d)}</span>
    case 'pivot':
      return <span className="text-teal-300">found {d.found ?? 0} · accepted {d.accepted ?? 0}</span>
    case 'evidence':
      return <span className="text-emerald-300">{d.verdict}{d.source ? ` · ${d.source}` : ''}</span>
    case 'hypothesis':
      return <span className="text-cyan-200">{summarize(d)}</span>
    case 'decision': case 'consult': case 'limit_hit': case 'error':
    case 'loop_detected': case 'directive_consumed':
      return <span className="text-slate-400">{summarize(d)}</span>
    case 'heartbeat': return null
    default: {
      const s = summarize(d)
      return s && s !== '{}' ? <span className="text-slate-500">{s}</span> : null
    }
  }
}

export default function Timeline({ events, apex }) {
  return (
    <ul className="space-y-1.5">
      {events.map((e, i) => {
        const hb = e.type === 'heartbeat'
        return (
          <li key={i}
              className={`text-sm border-l-2 pl-3 ${hb ? 'border-slate-900 opacity-50' : 'border-slate-800'}`}>
            <span className="text-slate-600 text-[11px]">{e.ts}</span>{' '}
            {hb
              ? <span className="text-slate-600 text-[11px]">♥ heartbeat{e.host ? ` · ${e.host}` : ''}</span>
              : <>
                  <span className={TYPE_COLOR[e.type] || 'text-slate-300'}>{e.type}</span>{' '}
                  {e.host && <span className="text-slate-400">{e.host}</span>}{' '}
                  <Body type={e.type} d={e.detail || {}} apex={apex} />
                </>}
          </li>
        )
      })}
    </ul>
  )
}
