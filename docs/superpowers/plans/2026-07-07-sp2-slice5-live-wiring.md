# SP2 Live Wiring — Browser Drive + Orchestrator `--crawl` (Record)

> **STATUS: ✅ DONE + LIVE-VERIFIED (2026-07-07).** Connects the SP2 deterministic
> harvest core (slices 1–4) to a real chrome-devtools-mcp browser and the hunt
> pipeline, end-to-end.

**What this delivers:** `python3 -m amaterasu.agent.orchestrator <apex> --scope <dir> --crawl`
drives a real, egress-proxied browser through the app, harvests the authenticated
endpoints, ranks them, and seeds the hunt surface with them — the SP1+SP2 payoff.

## Pieces

- **`agent/browser.py`** — `parse_network_rows` (rich `list_network_requests` parse:
  `reqid=N METHOD url [status]` → `{reqid,method,url,status}`, so basic harvest
  needs no per-request detail call) + `parse_response_body` (the `### Response Body`
  section of a `get_network_request` detail — the JS source the 403-bridge scans).
- **`agent/crawl.py`**
  - `LiveBrowser` — a persistent chrome-devtools-mcp session on a background event
    loop, so the **sync** crawl driver can issue many tool calls against **one**
    browser (async↔sync bridge via `run_coroutine_threadsafe`). Context manager.
  - `live_driver(live, in_scope_fn)` — maps crawl actions to tool calls:
    `navigate`→`navigate_page`, `records`→`list_network_requests`+`parse_network_rows`,
    `routes`→`take_snapshot`+in-scope link controls, `snapshot`→`take_snapshot`,
    `click`→`click`. Unit-tested with a fake `live`.
  - `crawl_live(host, …)` — launch the SP1 browser (egress-proxied, persistent
    per-apex profile ⇒ authenticated if the operator warmed it via assisted
    capture), `crawl_host` + optional `flow_walk`, dedup-merge, return
    `{host,endpoints,routes}`.
- **`agent/orchestrator.py`** — `--crawl` flag + `_crawl_seed_surface(...)`: crawl
  the apex, `endpoints_to_surface(...)`, pass as `seed_surface` into `run(...)`.
  **Fail-open** — any browser/crawl error prints a notice and hunts the fingerprint
  surface only. Flow-walk (LLM) enabled only when authenticated (`flow=bool(sess)`).

## Auth model

The browser authenticates via the **persistent `--userDataDir` profile**
(`targets/<apex>/chrome-profile/`) — chrome-devtools-mcp 1.5.0 exposes no
per-request cookie tool, and the SP1 assisted-capture warms exactly this profile.
So `--session` selects the AuthContext for the HTTP layer (arsenal tools + the
hunt agent), while the browser crawl reuses the warmed profile.

## Live verification (2026-07-07)

- `crawl_live("httpbin.org", …)` over the egress proxy drove a real Chrome,
  navigated the app, and harvested endpoints via
  `list_network_requests`→`parse_network_rows`→`harvest_endpoints`
  (`GET /`, `GET /flasgger_static/swagger-ui.css`). End-to-end drive + egress +
  parse + harvest proven. (Late-XHR/SPA-button endpoints are exactly what the
  `flow_walk` LLM step + a post-nav settle are for.)

## Tests

`parse_network_rows` + `parse_response_body` (2), `live_driver` mapping with a fake
`live` (1), `--crawl` parse + `_crawl_seed_surface` convert + fail-open (3). Full
agent suite green (489).

## Remaining follow-up (the one unshipped piece)

- **403 JS-bundle → leaklens bridge live wiring.** The deterministic bridge core
  (`collect_js_bundles`/`scan_bundles_for_secrets`/`merge_bundle_secrets`, SP2
  slice 3) is done + tested. The live `body_fn` can reuse `LiveBrowser` +
  `browser.parse_response_body`; the live `scan_fn` (run leaklens over the
  browser-captured bundle files) needs leaklens local-file input verified against
  the arsenal container. Not wired here — the crawl→surface→hunt path was the
  primary payoff. A short integration follow-up.
- A post-navigate settle/wait (e.g. `wait_for`) before reading `records`, to catch
  late XHR the immediate read misses.
