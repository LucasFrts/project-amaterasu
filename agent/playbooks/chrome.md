---
tool: chrome
vuln_classes: [xss, dom-xss, csrf]
mcp: mcp__chrome__*
tier: 1
profiles: [normal, stealth]
---
## WHEN
DOM/client-side XSS on a SPA; also confirms any scanner-flagged XSS.

## INVOKE
Seq: `mcp__chrome__navigate_page`(payload #frag)→`click`/`fill_form` to sink→`mcp__chrome__evaluate_script` reads marker→`take_snapshot`.

## READ
Step 3 is the verdict. `document.title === "XSSF_ab12cd"` (or your global marker being set) proves the payload's JavaScript **ran** in the target origin — the source→sink is live. If the title is unchanged, the payload reached the DOM as inert text and did NOT execute. Read the snapshot from step 4 to confirm the marker's effect is visible in the real rendered page (not just in the HTTP body), and to record which sink/route produced it. `evaluate_script` returning the marker plus a snapshot showing it is the reproducible PoC the 7-Q gate wants; note the exact source (`location.hash`, a `message` event, a query param) and the sink so the report names the data flow.

## CONFIRM
Confirmed DOM XSS = **observed execution in a browser context**: `evaluate_script` reads back the marker the payload wrote (`document.title`, a `window` global, a `fetch` you can see fire). The value must appear because the browser *ran* your code — pair it with the snapshot. **Confirm with a side-effect marker, never with a dialog** (see PITFALLS): an `alert()`/`confirm()`/`prompt()` left open wedges the whole chrome MCP session.

**NOT confirmation (downgrade to hypothesis):**
- The payload string is present in `document.body.innerHTML` / the page source but `document.title` (your marker) never changed — inserted as text/inert node, never executed. This is the single most common DOM false positive.
- Injected via `innerHTML`/`.html()`/`insertAdjacentHTML` and you used `<script>` or `<img onerror>` — the HTML5 parser inserts these but does NOT run them; only `<iframe src=javascript:>` / `<svg onload>` execute through that sink.
- Reflection lands in a text node or an HTML-escaped `<script>` string — no breakout, no run.
- A payload built into the DOM but never appended to the document (e.g. a detached `<p>` used only to decode HTML) does not execute (KB #29 Chrome innerHTML quirk).
- An `alert(1)` you *assume* fired but never captured via the dialog handler — inferred, not observed.
- Marker executes only on `about:blank`/attacker origin, or after a redirect off the in-scope host — out-of-scope execution is not a target finding.

## PITFALLS
- Headful Chrome leaks the real host IP if it bypasses egress — the agent-facing `mcp__chrome__*` must run with the proxy/WebRTC-off already wired (registry-enforced); never point it straight at a target on a bare IP.
- **HARD RULE — never use `alert()`/`confirm()`/`prompt()` or a `javascript:`-dialog payload to confirm XSS.** A modal JS dialog is NOT auto-dismissed by chrome-devtools-mcp: it stays open and *blocks every follow-up tool call* (the `evaluate_script` that would read your marker) until the full chrome MCP call timeout — a dead ~30s per wedge that can never convert the finding. Confirm execution ONLY with a non-interactive side-effect marker read back by `evaluate_script`: set `document.title`, a `window` global (`window.__x='tok'`), or fire a `fetch`/image to a benign marker URL, then read it back. (The deterministic DOM-XSS oracle auto-dismisses and records any stray dialog, but the hunt agent must not *rely on* firing one — drive the marker instead.)
- SPA sinks often fire only after hydration/route change — if `evaluate_script` runs too early the marker is absent though the bug is real; drive the route (click/fill) and re-read, or wait for the sink's render.
- Fragment (`#…`) payloads are never sent to the server — confirm the JS actually reads `location.hash`; a server-side WAF/log will show nothing, which is expected for pure DOM XSS.
- A `postMessage`-driven sink needs the message posted from a controlled frame with the right (missing/loose) origin check — reproduce the actual message, not just the URL.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/29-dom-xss-bypassing-server-side-cookie-overwrite-chrome-innerh.md` (Chrome innerHTML quirk — a `<p>` set via innerHTML but never appended does NOT produce XSS: the canonical "in the DOM ≠ executed" case), `578-dom-xss-to-account-takeover-not-so-dirty-dancing-in-gis-sdk.md`, `531-turb0-dom-xss-in-cyberchef-traversing-multiple-execution-con.md`, `496-account-hijacking-using-dirty-dancing-in-sign-in-oauth-flows.md` (fragment/token capture chains), `690-two-bypasses-for-chrome-s-sanitizer-api-searchlight-cyber.md`.
- Refs: `skills/xss-hunting/SKILL.md` (execution-semantics gate — `<iframe javascript:>` DOM-XSS primitive, innerHTML no-run rule, "observed execution not inferred" confirmation bar), `../Claude-Red/Skills/web/offensive-xss/SKILL.md` (confirm impact = browser runs your JavaScript).
- Tool: chrome-devtools-mcp — `navigate_page`, `fill_form`, `click`, `evaluate_script`, `take_snapshot` (`mcp__chrome__*`, registry-proxied per `agent/provider.py`).
