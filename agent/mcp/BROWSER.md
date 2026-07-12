# Browser layer — operator note

**Default driver:** `agent-browser` (`--browser-driver agent-browser`, the
default). It ATTACHES to OUR hardened Chrome over `--cdp` and never launches
its own browser on the default path — the leak gate below is unchanged.
`chrome-devtools-mcp@1.5.0` remains available as the fallback driver
(`--browser-driver chrome-devtools`).

Our Chrome is launched by `amaterasu.agent.browser.chrome_launch_argv` — a
native `google-chrome` process with `--proxy-server` + WebRTC-off +
`--remote-debugging-port` — for the agent-browser path. `launch_argv`'s
chrome-devtools-mcp argv is NOT used to open the CDP port: it lazy-launches
Chrome only on its first MCP tool call and never opens a standalone CDP port,
so agent-browser has nothing to attach to. `chrome_launch_argv` mirrors
`launch_argv`'s hardening (proxy, WebRTC-off, per-apex persistent profile)
against the real Chrome binary instead.

Registered as the `chrome` MCP server in `amaterasu-mcp.json`; the per-apex
egress + scope + profile flags are added at launch time.

## Cloud provider opt-in (fail-closed, off by default)

`--browser-provider {chrome-cdp(default),kernel,browserless,browserbase}`
selects the browser backend. Cloud providers bypass the egress mesh entirely
(they never see the VPNGate/Proton pool) and are behind a double-latch in
`amaterasu.agent.agent_browser.resolve_browser_provider`:

1. the provider's API key env var is present (`KERNEL_API_KEY` /
   `BROWSERLESS_API_KEY` / `BROWSERBASE_API_KEY`), AND
2. `AMATERASU_ALLOW_CLOUD_BROWSER=1` is set.

Either miss silently falls back to `chrome-cdp` (never a silent third-party
egress). When a cloud provider IS authorized, an egress banner is printed
before the run starts (`BROWSER EGRESS = <provider> cloud, NOT the
VPNGate/Proton pool; exit IP = <provider> infra`) so the operator can't miss
the exit-IP change.

## Egress (MANDATORY — the host has NO VPN)

Both drivers launch a **local** Chrome on the host. It MUST egress through
the proxy pool or it leaks the host IP. Chrome is launched with
`--proxy-server=http://127.0.0.1:8888` (haproxy, published on host loopback by
`arsenal/docker/docker-compose.yml`) plus WebRTC-off flags so a STUN
handshake cannot leak the real IP past the proxy. Override the proxy with the
`AMATERASU_BROWSER_PROXY` env var if your topology differs.

Bring the egress pool up first: `./arsenal/docker/egress-up.sh`.

## Leak-test gate (run BEFORE using the browser layer)

    python3 -m amaterasu.agent.browser doctor <apex>

- **OK**  → the browser's exit IP is a VPNGate/Proton exit, not the host. Proceed.
- **LEAK** → exit IP == host IP (or empty). The browser layer is disabled for the
  run; fix the egress/proxy tier (`docs/egress-bringup.md` §4) and re-run.

This gate is unchanged by the driver swap: agent-browser attaches to the same
proxy-hardened Chrome that chrome-devtools-mcp used, so the same leak test
covers both.

## Assisted capture (bot-locked login, Producer A)

The bot-block bypass: log in by hand in a **real** (non-WebDriver) Chrome, then
harvest the authenticated session.

1. Launch a real Chrome for the apex — egress-proxied, persistent profile, remote
   debugging on:

       python3 -m amaterasu.agent.browser up <apex> --port 9333

   This runs the egress leak-doctor first and **refuses to launch if the browser
   would leak the host IP** (fail-closed; override with `--i-know-egress-leaks`),
   then opens headful Chrome via `chrome_launch_argv(...)`.
2. **Log in each registered user by hand** (pass bot-check / CAPTCHA / 2FA), then
   click into the authenticated area so the browser sends at least one
   authenticated request (the session cookies ride its `Cookie:` header).
3. Save each logged-in session into an AuthContext:

       python3 -m amaterasu.agent.browser capture <apex> --name userA --port 9333

   This attaches via `--browserUrl` (chrome-devtools) or `--cdp` (agent-browser),
   reads the in-scope network requests, and extracts cookies from the sent
   `Cookie:` header (this captures **HttpOnly** auth cookies —
   `document.cookie` cannot) plus any `Authorization` / `X-CSRF*` headers.
   Writes `targets/<apex>/sessions/userA.json` (gitignored). Reuse it with the
   orchestrator's `--session userA` (Slice 1).

Re-capture when `python3 -m amaterasu.agent.session doctor <apex>` reports STALE.
The persistent `targets/<apex>/chrome-profile/` means you log in ONCE; the warmed,
bot-passed profile persists across runs.

## HAR evidence (opt-in)

A full-traffic HAR capture is available as opt-in evidence, separate from the
leaklens secrets sweep. It is written to
`targets/<apex>/evidence/har/<host>.har` (`amaterasu.agent.crawl.har_evidence_path`)
and is mined by the hunter/replay layer on demand — it is not collected by
default on every crawl.

## Scope-gate note

`launch_argv(..., scope_gate=True)` (chrome-devtools-mcp path) emits one
`--allowedUrlPattern` per in-scope pattern (native browser scope-gate).
**`--allowedUrlPattern` requires Chrome 149+**; on older Chrome it is inert,
and the existing post-nav / post-PoC scope audit remains the active gate.
`chrome_launch_argv` (agent-browser path) drops this flag entirely — native
Chrome has no such option — so the post-nav / post-PoC scope audit is the
sole gate on that path. The leak-test launch uses `scope_gate=False` (it only
navigates to the IP echo).
