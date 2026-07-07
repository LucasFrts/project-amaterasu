# Browser layer (chrome-devtools-mcp) — operator note

**Pinned:** `chrome-devtools-mcp@1.5.0`. Egress-proxied, WebRTC-off, leak-tested.
Registered as the `chrome` MCP server in `amaterasu-mcp.json`; the per-apex
egress + scope + profile flags are added at launch time by
`amaterasu.agent.browser.launch_argv`.

## Egress (MANDATORY — the host has NO VPN)

chrome-devtools-mcp launches a **local** Chrome on the host. It MUST egress
through the proxy pool or it leaks the host IP. Chrome is launched with
`--proxyServer=http://127.0.0.1:8888` (haproxy, published on host loopback by
`arsenal/docker/docker-compose.yml`) plus WebRTC-off `--chromeArg`s so a STUN
handshake cannot leak the real IP past the proxy. Override the proxy with the
`AMATERASU_BROWSER_PROXY` env var if your topology differs.

Bring the egress pool up first: `./arsenal/docker/egress-up.sh`.

## Leak-test gate (run BEFORE using the browser layer)

    python3 -m amaterasu.agent.browser doctor <apex>

- **OK**  → the browser's exit IP is a VPNGate/Proton exit, not the host. Proceed.
- **LEAK** → exit IP == host IP (or empty). The browser layer is disabled for the
  run; fix the egress/proxy tier (`docs/egress-bringup.md` §4) and re-run.

## Assisted capture (bot-locked login, Producer A)

The bot-block bypass: log in by hand in a **real** (non-WebDriver) Chrome, then
harvest the authenticated session.

1. Launch a real Chrome for the apex — egress-proxied, persistent profile, remote
   debugging on. Use `launch_argv(apex, apex_dir, patterns, headless=False,
   remote_debug_port=9333)` (a `browser up --assist` wrapper is a follow-up).
2. **Log in each registered user by hand** (pass bot-check / CAPTCHA / 2FA), then
   click into the authenticated area so the browser sends at least one
   authenticated request (the session cookies ride its `Cookie:` header).
3. Save each logged-in session into an AuthContext:

       python3 -m amaterasu.agent.browser capture <apex> --name userA --port 9333

   This attaches via `--browserUrl`, reads the in-scope network requests, and
   extracts cookies from the sent `Cookie:` header (this captures **HttpOnly**
   auth cookies — `document.cookie` cannot) plus any `Authorization` / `X-CSRF*`
   headers. Writes `targets/<apex>/sessions/userA.json` (gitignored). Reuse it
   with the orchestrator's `--session userA` (Slice 1).

Re-capture when `python3 -m amaterasu.agent.session doctor <apex>` reports STALE.
The persistent `targets/<apex>/chrome-profile/` means you log in ONCE; the warmed,
bot-passed profile persists across runs.

## Scope-gate note

`launch_argv(..., scope_gate=True)` emits one `--allowedUrlPattern` per in-scope
pattern (native browser scope-gate). **`--allowedUrlPattern` requires Chrome
149+**; on older Chrome it is inert, and the existing post-nav / post-PoC scope
audit remains the active gate. The leak-test launch uses `scope_gate=False`
(it only navigates to the IP echo).
