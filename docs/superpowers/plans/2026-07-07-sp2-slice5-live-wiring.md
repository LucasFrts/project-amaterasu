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

## 403 JS-bundle → leaklens bridge — LIVE (2026-07-07)

Closed. `leaklens scan <dir>` accepts a **local directory** (verified: `leaklens
scan --help` → "Scan a file, directory, git repository, HTTP(S) URL…"), so the
browser-captured bundles are swept even though leaklens's own fetch is 403'd.

- **`crawl.live_bundle_body_fn(live)`** — `body_fn(url)`: find the request via
  `list_network_requests`, dump its response body to a host temp file with
  `get_network_request(responseFilePath=…)` (avoids inline truncation of big
  bundles), read it; falls back to the inline `### Response Body`.
- **`crawl.leaklens_scan_fn(apex_dir, host=…, exec_fn=…)`** — writes the bodies to
  `apex_dir/.crawl-bundles/*.js`, runs leaklens over the dir (`exec_fn`, default
  `_docker_leaklens_scan` = `docker cp` + `docker exec … leaklens scan <dir>
  --format json`), and normalizes.
- **`crawl.leaklens_filescan_to_json`** — leaklens file-scan output is the
  noseyparker schema (`RuleID`/`RuleName`, no per-match file provenance), not the
  dinosn `rule`/`url`/`validation` shape. This normalizes it so it flows through
  the existing `fingerprint._leaklens_secrets` parser unchanged.
- **`crawl_live(…, sweep_secrets=True)`** runs the sweep over the harvested
  `bundles` and returns `secrets`; the orchestrator's `_crawl_seed_surface`
  enables it and persists `targets/<apex>/crawl-secrets.json` (gitignored).

**Live-verified:** `leaklens_scan_fn` (real `docker exec` into `amaterasu-arsenal`)
found the AWS key in a browser-captured bundle → parsed to
`np.aws.1: browser bundle (t.com)`. `crawl_host` now also returns `bundles`.

## Remaining follow-up (minor)

- Merge `result["secrets"]` into the formal fingerprint `js.secrets` / report
  (crawl runs before `run()`, so today they land in `crawl-secrets.json` + the log,
  not `fp.js.secrets`).
- A post-navigate settle/wait (e.g. `wait_for`) before reading `records`, to catch
  late XHR the immediate read misses.
- Per-bundle secret attribution (leaklens file-scan JSON has no per-match file
  field; scan-per-file would restore it at N× cost).
