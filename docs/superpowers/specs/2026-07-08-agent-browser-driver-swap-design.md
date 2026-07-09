# Design: agent-browser as the browser driver (A + provider opt-in)

**Date:** 2026-07-08
**Status:** approved-for-planning
**Author:** brainstorm w/ Lucas

## Problem

The hunt pipeline drives a browser through `chrome-devtools-mcp@1.5.0` in two
places: headless deep crawl (`crawl_live`) and headful assisted drive
(`copilot`/`drive_loop`). That layer has real limits for our use:

- **Nav-flow fragility** — the `LiveBrowser` stdio-MCP startup is a 120 s
  event-loop/thread dance; no persistent daemon, no first-class `wait --load`.
- **Token bloat** — chrome-devtools tool results are verbose; `current_url`
  today pays for a full `take_snapshot`.
- **Thin bug-bounty surface** — only `list_network_requests` /
  `get_network_request`. No HAR, no request interception/mock, no filtered
  request inspection, no auth vault.
- **No native egress control** — chrome-devtools-mcp has no `--proxyServer` of
  its own; we bolt proxy + WebRTC-off onto the Chrome argv in `launch_argv`
  (the [[chrome-mcp-ip-leak]] CRITICAL).

[agent-browser](https://github.com/vercel-labs/agent-browser) (Vercel-labs,
native Rust CLI, built for AI agents) addresses the first three directly:
compact/`--json`/`read` output, persistent daemon + `wait`, and a rich network
surface (`network requests` filtering, full req/resp detail, HAR record,
`network route` intercept/abort/mock), plus `--profile`/`--session`/auth-vault
state, `react`/`mobile` profiles, a `--cdp` attach mode, and an
`agent-browser mcp` server mode.

## Hard constraint (non-negotiable)

**The host has NO VPN.** IP cover is *only* the containerized egress mesh
(VPNGate/Proton) reached through our Chrome launched with `--proxy` + WebRTC-off
(`launch_argv`) and validated by the `browser doctor` leak gate. agent-browser
exposes `--proxy` but has **no documented WebRTC-off flag** — proxy alone still
leaks the real IP via STUN. Therefore agent-browser must **not** be trusted to
launch the browser on the default path. See [[chrome-mcp-ip-leak]],
[[egress-layer-no-host-vpn]].

## Chosen approach: A + provider opt-in

**A — driver swap behind the existing `BrowserBackend` Protocol, driving OUR
hardened Chrome over CDP.** agent-browser only *drives/observes*; our
`launch_argv` Chrome (proxy + WebRTC-off + scope-gate + `--remote-debugging-port`)
stays the thing that touches the network, so the `browser doctor` leak gate
stays valid untouched.

**+ provider opt-in** — a gated, fail-closed path lets the operator use
agent-browser's cloud stealth providers (Kernel / Browserless / Browserbase)
when explicitly requested, with a double-latch and a banner making clear the IP
cover has changed to the provider's cloud.

### Why A over full MCP replacement (B)

1. **Leak safety unchanged** — our Chrome still launches; the leak gate needs no
   re-validation. B would have agent-browser launch Chrome with `--proxy` only,
   reintroducing the STUN/WebRTC leak with no proven mitigation.
2. **Blast radius** — A adds one backend class behind an existing Protocol;
   `CDPBackend` stays as fallback. B re-maps every `mcp__chrome__*` call and
   swaps the `chrome` MCP server.
3. **New tool off the critical path** — our proven Chrome does the sensitive
   work; agent-browser only observes/drives. Failure falls back to `CDPBackend`.
4. **Same upside, less cost** — HAR / `network route` / filtered inspection /
   compact output / persistent daemon all work over the `--cdp` session, so we
   need not let agent-browser launch Chrome to get them.

A is the *path to* B: once (if) agent-browser ships proven WebRTC-off and we want
to retire Google's Chrome, A→B is trivial because everything already sits behind
the Protocol.

### Capability coverage (what the bughunter gets)

**Full over `--cdp` (our Chrome), no loss:** core (open/navigate/snapshot/click/
fill/type/press/wait/read/screenshot/eval/close), **network** (requests filter by
type/method/status, full req/resp detail, `network route` intercept/abort/mock,
HAR start|stop), react (tree/inspect/renders/suspense/vitals), mobile
(viewport/device/geo/touch/swipe via CDP emulation), debug (console/errors/
tracing/profiling/recording/clipboard/diff/batch), state-runtime (cookies/
storage/auth-vault/state save·load), dashboard (live viewport + activity feed),
MCP mode (`agent-browser mcp --tools all`).

**Launch-time, therefore governed by OUR launch (not agent-browser):** `--proxy`
/ WebRTC-off / scope-gate; `--profile` / user-data-dir (our per-apex profile /
AuthContext flow already covers this).

**Only thing A cannot do simultaneously:** the cloud providers (Kernel /
Browserless / Browserbase) — they *replace* the browser and bypass our egress
mesh. Handled by the gated provider opt-in below.

## Architecture

```
              ┌─ copilot/drive_loop ──┐   ┌─ crawl_live (deep crawl) ─┐
              │  BrowserBackend        │   │  crawl driver (crawl.py)   │
              └──────────┬─────────────┘   └────────────┬───────────────┘
  AgentBrowserBackend ◄──┘                              │
              │                    AgentBrowser session (shared)
              └──────────────┬───────────────────────────┘
                             │  agent-browser mcp --tools all  (stdio; --cdp fallback)
                             ▼
        OUR hardened Chrome  ← launch_argv(proxy + WebRTC-off + scope-gate,
                             │                --remote-debugging-port=P)
                             ▼  egress mesh (VPNGate/Proton) ← `browser doctor` gate unchanged
```

**Transport decision:** default to **`agent-browser mcp --tools all`** over
stdio — it reuses the exact pattern `LiveBrowser` already implements (stdio MCP
client), so the wrapper changes little and the full tool surface arrives at once.
CLI-`--cdp` is plan B if MCP-mode conflicts with the daemon.

**Out of scope (follow-ups):** the `explore` / browser-use vision stack (a
different browser-use + vision-LLM stack, `tooling/browser-use/run.sh`); retiring
chrome-devtools-mcp entirely (→ B, trivial later); exposing `network route`
intercept/mock as a new hunting skill.

## Components

| Component | Role | Location |
|---|---|---|
| `AgentBrowser` | Bring up our Chrome (`launch_argv` + `--remote-debugging-port`) + attach agent-browser (mcp/cdp); normalized `.call(action,args)->text`; lifecycle (context manager) | `agent/agent_browser.py` (new) |
| `AgentBrowserBackend` | Implements `BrowserBackend` for drive_loop; maps observe_network / get_request / snapshot_dom / current_url / navigate / click / evaluate → agent-browser tools | `agent/browser_backend.py` (+class) |
| agent-browser crawl driver | agent-browser variant of the crawl.py:711 action→tool mapping | `agent/crawl.py` |
| output parsers | Normalize agent-browser `--json`/text into the dicts `B.parse_*` already produce (network rows, request, current_url) | `agent/browser.py` |
| provider opt-in | `--browser-provider {chrome-cdp(default),kernel,browserless,browserbase}`; cloud providers pass an explicit fail-closed gate | `orchestrator.py`, `agent_browser.py` |
| leak gate | Reuse `browser doctor`; for cloud provider add a check "exit-IP ≠ host AND provider explicitly authorized" + banner | `agent/browser.py` |
| install/doctor | `install_tools.sh`: `npm i -g agent-browser` + `agent-browser install` (downloads Chrome); `arsenal doctor` checks presence | `install.sh` / `install_tools.sh` |

## Data flow

**Drive-loop (copilot, headful):**
```
copilot.run(apex)
 └─ launch_argv(headless=False, remote_debug_port=P)   → our Chrome up, hardened
 └─ AgentBrowser(argv, port=P).__enter__()             → attach `agent-browser mcp --tools all` (stdio)
 └─ AgentBrowserBackend(session)                        → implements BrowserBackend
 └─ drive_loop(backend, ...)                            → UNCHANGED (talks only to the Protocol)
      observe_network → `network requests --json`
      get_request     → `network request <id> --json`
      snapshot_dom    → `snapshot -i`
      current_url     → `get_url`   (cheaper than a full take_snapshot — token win)
      navigate/click/evaluate → `open` / `click @ref` / `eval`
      post-action nav audit → real current_url (as today; scope-gate preserved)
```

**Deep-crawl (crawl_live, headless):**
```
crawl_live(host)
 └─ launch_argv(headless=True, remote_debug_port=P)
 └─ AgentBrowser(argv, port=P)
 └─ agent-browser crawl driver runs actions → normalizes output
      body_fn: `network requests` → find reqid → `network request <id> --json` (dump body to file, no truncation)
      + NEW optional: `network har stop` → full crawl HAR for leaklens to sweep bundles
```

Key: `drive_loop` and the crawl logic **do not change** — only the implementation
behind `.call()` / the Protocol. agent-browser `--json` output is normalized to
the same dicts `B.parse_network_rows` / `parse_network_request` /
`parse_current_url` already return, so downstream consumers stay intact.

## Provider opt-in + egress safety (the gate)

```
--browser-provider chrome-cdp   (DEFAULT)
   → our Chrome + agent-browser --cdp. Leak gate = current `browser doctor`. Safe by construction.

--browser-provider {kernel|browserless|browserbase}   (EXPLICIT opt-in)
   → agent-browser -p <provider> launches Chrome in the provider cloud.
   FAIL-CLOSED gate, ALL required or it refuses:
     1. explicit CLI flag (never a default)
     2. provider env present (KERNEL_API_KEY etc.)
     3. AMATERASU_ALLOW_CLOUD_BROWSER=1 (second conscious latch)
     4. banner: "egress = <provider> cloud, NOT the VPNGate/Proton pool; exit IP = provider infra"
   → any missing → refuse, fall back to chrome-cdp. Never silently leaks to cloud.
```

Hard rule: a cloud provider **bypasses the egress mesh**, so it is never a
default, requires a double-latch, and the banner makes the changed IP cover
explicit — preserving the invariant "host with no VPN never does bare surface".

## Testing

Deterministic, following the repo's `--mock`/Fake pattern:

- `FakeAgentBrowser` records `.call()` (like `FakeProvider`) → drive_loop and
  crawl tested with no network/Chrome.
- Parser tests: agent-browser `--json` fixtures → assert they become the same
  dicts as today (`parse_network_rows`, `parse_network_request`,
  `parse_current_url`). Golden-file.
- Provider-gate tests: each missing-latch combination → assert refuse + fallback
  to chrome-cdp (fail-closed).
- Protocol-conformance: `AgentBrowserBackend` satisfies `BrowserBackend` (same
  tests `CDPBackend` passes).
- Leak-gate test: existing `browser doctor` stays green; new test for the cloud
  banner/gate.
- Integration (non-unit, behind the pragma like `LiveBrowser`): real smoke vs
  httpbin over egress — manual/CI-opt only.

## Migration & rollback

- Flag `--browser-driver {agent-browser(new default) | chrome-devtools(fallback)}`.
  `LiveBrowser` / `CDPBackend` stay alive one cycle.
- Cut order: `crawl_live` first (headless, lower risk) → then copilot/drive_loop.
- Rollback = one flag. Delete chrome-devtools-mcp only after N clean runs.

## Open questions (resolve in planning)

- Does `agent-browser mcp --tools all` play nicely with an externally-launched
  Chrome over `--cdp`, or must we use CLI-`--cdp` per command? (transport A vs B)
- agent-browser `@ref` element addressing vs chrome-devtools `uid` — mapping cost
  in `AgentBrowserBackend.click`.
- HAR-to-leaklens: feed HAR directly or keep the current per-bundle dump path.
