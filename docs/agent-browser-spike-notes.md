# agent-browser spike notes (task 1)

Spike for `docs/superpowers/plans/2026-07-08-agent-browser-driver-swap.md`,
resolving the D1/D2 open decisions from
`docs/superpowers/specs/2026-07-08-agent-browser-open-decisions.md`.

## AB_PIN

```
agent-browser@0.31.1
```

Installed via `npm install -g agent-browser` (npm registry package, not brew/cargo).
`agent-browser install` downloaded its own Chrome 150.0.7871.115 to
`~/.agent-browser/browsers/chrome-150.0.7871.115` — **unused** on the attach
path (see below), but required for the install to complete cleanly and kept
because other agent-browser subcommands (e.g. `install --with-deps`) expect it.

## D1 — does `agent-browser` attach to our already-running Chrome via `--cdp`? PASS (both CLI and MCP mode)

**Verdict: PASS.** `--cdp <port>` is a *global* CLI flag (not an `mcp`-subcommand-only
flag), and it works identically whether you invoke a plain CLI subcommand or
`agent-browser mcp`.

### How our hardened Chrome was actually brought up

The brief's suggested path — running `npx chrome-devtools-mcp@1.5.0 ... --remote-debugging-port=9333`
(the exact argv `amaterasu.agent.browser.launch_argv(...)` prints) — does **not**
open the CDP port immediately. `chrome-devtools-mcp` is itself a stdio MCP
server; it launches Chrome **lazily**, only after an MCP client sends it a
tool call. With no MCP client attached to its stdin, the process just prints
its startup banner and (if stdin closes) exits without ever spawning Chrome.
This was confirmed directly: the argv ran to completion twice (once with
stdin closed immediately, once piped from `tail -f /dev/null` to hold it
open) and `curl`/`urllib` against `127.0.0.1:9333` got `Connection refused`
both times — no Chrome process, no listening port.

Fallback used instead (equivalent hardening, translated to native Chrome
flags, matching what `launch_argv`'s `--chromeArg=...` entries pass through
to Chrome under the hood):

```bash
/usr/bin/google-chrome \
  --proxy-server=http://127.0.0.1:8888 \
  --user-data-dir=amaterasu/targets/example.com/chrome-profile-direct \
  --force-webrtc-ip-handling-policy=disable_non_proxied_udp \
  --disable-features=WebRtcHideLocalIpsWithMdns \
  --headless=new --no-first-run --no-default-browser-check \
  --remote-debugging-port=9333 --remote-debugging-address=127.0.0.1 \
  about:blank
```

This produced an immediate `DevTools listening on ws://127.0.0.1:9333/...`
and `GET http://127.0.0.1:9333/json/version` returned a normal CDP version
payload. Egress through the proxy was confirmed indirectly: the captured
request's `Accept-Language` header (`pt-BR,pt;q=0.9,...`) matches the proxy
egress node's locale, not this host's.

**Note for Task 2/4 implementers:** `agent.browser.launch_argv()` builds an
argv for `chrome-devtools-mcp`, which is a *different* MCP server (the one
we're replacing) — it is not a generic "launch Chrome with these flags"
helper, and its argv cannot be run standalone to just get a CDP port open.
Whatever supersedes `launch_argv` for agent-browser needs to either (a) launch
Chrome directly with native flags (as done here), or (b) drive
`chrome-devtools-mcp` through one real MCP tool call first to force the lazy
launch, then read its CDP port. Recommend (a) — it's what this spike used
and it's simpler.

### CLI-mode attach

```
$ agent-browser --cdp 9333 open https://httpbin.org/headers
✓
  https://httpbin.org/headers
```

Subsequent `network requests --json` on the same `--cdp 9333` invocation shows
`"lifecycle":{"effectiveLaunch":{"browserLaunched":true,...},"launched":false,...,"reused":true,...}`
— `"launched": false` / `"reused": true` confirms agent-browser attached to
the existing Chrome rather than spawning its own.

### MCP-mode attach

Verified by hand-rolling a minimal JSON-RPC 2.0 client over stdio against
`agent-browser mcp --tools all --cdp 9333`:

1. `initialize` → returns `serverInfo.name: "agent-browser"`, `version: "0.31.1"`, protocol `2025-11-25`.
2. `notifications/initialized` sent.
3. `tools/call` with `name: "agent_browser_get_url"` → returned
   `{"content":[{"text":"https://httpbin.org/headers","type":"text"}],"isError":false,"structuredContent":{"exitCode":0,"response":{"data":{"lifecycle":{"effectiveLaunch":{"browserLaunched":true,...},"launched":false,...,"reused":true,...},"url":"https://httpbin.org/headers"},"error":null,"success":true},...}}`

The URL returned (`https://httpbin.org/headers`) is the exact page navigated
to via the earlier plain-CLI `open` call on the same Chrome/port, and
`"reused": true` again confirms attach-not-launch. **MCP mode does honor
`--cdp <port>` for attach — no CLI fallback needed.** Task 4 can use
`agent-browser mcp --tools all --cdp <port>` directly as originally preferred
in D1.

Also note: `agent-browser mcp --help` shows `--cdp` is not listed under `mcp`'s
own usage line (`Usage: agent-browser mcp [--tools <profiles>]`) because it's
inherited from the global option set, not an `mcp`-specific flag — pass it
before or after `mcp` on the command line, e.g.
`agent-browser --cdp 9333 mcp --tools all` or `agent-browser mcp --tools all --cdp 9333`
(both were accepted; the fixture run above used the latter form, matching the brief).

## Fixture contents (real, recorded under `agent/tests/fixtures/agent_browser/`)

All four fixtures were captured against the httpbin fallback session above via
plain CLI `--cdp 9333` (MCP-mode `tools/call` output has the same payload
wrapped one level deeper — see `structuredContent.response` shape above, which
Task 3/7 parsers should account for if they ever read raw MCP responses
instead of CLI `--json` stdout).

### `network_requests.json`

Top-level shape: `{"success": bool, "data": {"lifecycle": {...}, "requests": [...]}, "error": null}`.

Each entry in `data.requests[]`:
```json
{
  "headers": {...},
  "method": "GET",
  "mimeType": "application/json",
  "requestId": "B7BDD4D2635F9C78E81B936BF46A626F",
  "resourceType": "Document",
  "responseHeaders": {...},
  "status": 200,
  "timestamp": 1783563618926,
  "url": "https://httpbin.org/headers"
}
```

**Important for Task 3 parsers — `requestId` format is NOT uniform.** Two
requests were captured (the navigation + a `favicon.ico` fetch) and they got
different id shapes:
- `"B7BDD4D2635F9C78E81B936BF46A626F"` — a raw CDP-style hex request id (32 hex chars).
- `"778104.2"` — a Playwright-style `<pid-or-context>.<ordinal>` id.

Do not assume a single id regex/type; treat `requestId` as an opaque string.

### `network_request_detail.json`

Fetched via `network request <requestId> --json` using the CDP-hex id above.
Top-level shape: `{"success": bool, "data": {...}, "error": null}` — same
envelope as the list endpoint but `data` is a single object (no `requests`
array), with the same fields as a list entry **plus** `responseBody` (a raw
string, itself JSON-encoded text in this case — the httpbin JSON body,
so it needs an inner `json.loads` if the caller wants structured data) and
`lifecycle`.

### `get_url.txt`

Plain text, single line, trailing newline: `https://httpbin.org/headers\n`.
Not JSON — no `--json` flag was passed (the brief's command didn't use one);
if a parser wants JSON it must add `--json` itself (`get url --json` was not
separately captured in this spike, keep that in mind for Task 3/7).

### `snapshot.txt` (D2 — `@ref` token format)

Plain text accessibility-tree dump, one line per node, indentation shows tree
depth. The `-i` (interactive-only) filter on `https://httpbin.org/headers`
returned exactly one interactive node — Chrome's own built-in "pretty-print
JSON" checkbox that Chrome injects into its raw-JSON viewer page (confirmed by
also running a non-`-i` `snapshot`, which showed the StaticText JSON body plus
the same checkbox inside a `form`/`LabelText`):

```
- checkbox "Estilos de formatação" [checked=false, ref=e1]
```

**Ref-token format:** `ref=e1` (bare `e<N>`, 1-indexed, no `@` prefix inside
the snapshot output itself). The `@` is only added when *addressing* the
element in a later command (`agent-browser click @e1`, `agent-browser get text @e1`,
etc.) — the snapshot itself prints the bare `e1`/`e2`/... token in
`[checked=..., ref=e1]`-style attribute lists appended after the accessible
name. Confirms D2: element addressing is `@e<N>` where `e<N>` comes verbatim
from a prior `snapshot`'s `ref=` attribute.

## install_tools.sh

`install_tools.sh` did **not exist** anywhere in the `amaterasu` repo before
this spike (only the sibling `claude-bug-bounty/install_tools.sh` in the
parent bug-bounty workspace exists, and it is a different project). The task
brief says to add the agent-browser block "near the other tool installs in
`install_tools.sh`" — since there is no pre-existing file to add near, this
spike created `amaterasu/install_tools.sh` fresh, containing only the exact
block from the brief (`npm install -g agent-browser && agent-browser install`
guarded by `command -v agent-browser`). A later task (or a human) should
decide whether other arsenal-tool installs should move into this file too;
out of scope for this spike.

## Egress / safety notes

- The Docker egress mesh (`amaterasu-haproxy`, `docker-egress-{1,2,3}-1`,
  `amaterasu-proton-egress`) was already up and was not restarted.
- The fallback Chrome used `--proxy-server=http://127.0.0.1:8888` (the same
  `BROWSER_PROXY_URL` `launch_argv` uses) and the same WebRTC-disabling flags
  `launch_argv` passes via `--chromeArg`, so the spike traffic egressed
  through the proxy mesh, not the host's real IP, consistent with
  `docs/egress-bringup.md`.
- `--scope-gate=False` was used per the brief (spike only; not a production
  hunt), target was the neutral `https://httpbin.org/headers`.
