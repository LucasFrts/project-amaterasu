# Open decisions — agent-browser driver swap (review-later)

**Date:** 2026-07-08
**Status:** decided-provisionally (revisit any time; change is cheap — all behind the Protocol)
**Lens for every call below:** efficiency of the tool for **bug-bounty + active-pentest hunting** (fast tight loops, low token cost, rich request surface, no IP-leak regression).

These resolve the three "open questions" in
`2026-07-08-agent-browser-driver-swap-design.md`. Each records the decision, the
why, and the concrete trigger that would flip it.

---

## D1 — Transport: `agent-browser mcp --tools all` over stdio (attach our Chrome via `--cdp`)

**Decision:** Drive agent-browser through its **MCP server mode**
(`agent-browser mcp --tools all`) over stdio, pointed at our externally-launched
hardened Chrome with the global `--cdp <port>` flag. CLI-`--cdp`-per-command is
the documented fallback (plan B) if MCP-mode cannot attach.

**Why (hunting efficiency):**
- A crawl/drive loop issues dozens of calls against ONE browser. MCP-mode keeps a
  persistent stdio session — the exact shape `LiveBrowser` already runs — so the
  wrapper barely changes and there is no per-call reconnect/handshake tax.
- `--tools all` exposes the full surface (core + network + react + mobile + state)
  in one registration, so HAR / `network route` / react-tree are one call away
  during a hunt without re-launching.
- Structured JSON-RPC results are cleaner to normalize than scraping CLI stdout.

**Risk / mitigation:** whether `agent-browser mcp` honors `--cdp <port>` to
*attach* (vs launch its own) is unverified — that is exactly what the plan's
spike task proves first. If attach fails, fall back to CLI-`--cdp` (agent-browser's
background daemon keeps the browser warm, so tight loops are still viable).

**Revisit if:** MCP-mode attach proves flaky, OR CLI-`--cdp` benchmarks materially
faster on a real crawl.

---

## D2 — Element addressing: adopt agent-browser `@ref`, opaque round-trip

**Decision:** Use agent-browser's native `@ref` addressing end-to-end. `snapshot`
returns the ref-annotated tree; `click` passes the ref straight back. Treat the
ref as an **opaque token** that round-trips snapshot→click. **No** `uid`↔`@ref`
translation layer.

**Why (hunting efficiency):**
- Snapshot and click must speak the same scheme from the same tool; swapping the
  driver changes the snapshot format anyway, so preserving chrome-devtools `uid`
  buys nothing and adds a lossy mapping.
- `snapshot -i` (interactive/compact) is smaller and ref-annotated — cheaper
  tokens and easier for the hunt LLM to pick a target.
- `drive_loop` already treats the address as opaque (gets it from snapshot, hands
  it to click), so nothing upstream cares which scheme it is.

**Cost:** the snapshot parsers (`parse_current_url`, control/link extraction) must
be re-implemented for agent-browser's snapshot format — a plan task, not a
blocker.

**Revisit if:** we ever need to correlate a ref across two different drivers in
one session (not a current use case).

---

## D3 — HAR vs per-bundle dump for the leaklens secrets sweep

**Decision:** Keep the **per-bundle `network request <id>` body dump** as the
default feed into leaklens (unchanged, proven, targeted). Add
`network har start|stop` as an **opt-in** capture saved as a hunt evidence
artifact under `targets/<apex>/evidence/` — for the hunter/replay to mine — **not**
wired into the leaklens path.

**Why (hunting efficiency):**
- For secrets-in-JS, the per-bundle path hands leaklens exactly the JS bundles it
  scans. HAR captures *everything* (images, css, every response) → bigger, needs
  filtering down to JS, more disk/parse for no extra secrets.
- HAR is still high-value as a **full-traffic artifact** for a hunter: request
  replay, parameter mining, auth-flow reconstruction. So we capture it as
  evidence when asked, without bloating the secrets sweep.
- Best of both, zero regression to the working 403-leaklens bridge.

**Revisit if:** leaklens gains a HAR-native scan mode, OR we find the per-bundle
path misses bundles that HAR would catch.

---

## Summary

| # | Question | Decision | Cheap to flip? |
|---|---|---|---|
| D1 | transport | `agent-browser mcp --tools all` + `--cdp` attach; CLI-`--cdp` fallback | yes (spike-gated) |
| D2 | element addressing | native `@ref`, opaque round-trip, no translation | yes |
| D3 | HAR vs per-bundle | per-bundle default for leaklens; HAR opt-in evidence | yes |

All three sit behind the `BrowserBackend` Protocol / driver flag, so reversing any
one is a localized change, not a rewrite.
