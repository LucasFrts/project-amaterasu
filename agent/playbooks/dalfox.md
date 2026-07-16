---
tool: dalfox
vuln_classes: [xss, dom-xss]
mcp: mcp__arsenal__arsenal_dalfox
tier: 2
profiles: [normal, stealth]
---
## WHEN
Param reflects a marker UNESCAPED; one url+param.

## INVOKE
`mcp__arsenal__arsenal_dalfox(target=URL, args=["-p","q"])`; +`--deep-domxss` (DOM); stealth: low conc.

## READ
Dalfox prints a `[POC]` / `[V]` (verified) line per finding: the exact URL, the injected parameter, the **reflection context** it classified (HTML body, attribute, `<script>` string, URL, or DOM sink via `--deep-domxss`), the payload that triggered, and often a `[G]`/grep evidence snippet. Read the context field first — it tells you which sink family you are in and whether the payload broke out of quoting. `[V]` means dalfox re-requested and re-observed the payload unencoded in an executable position; `[POC]` alone is a candidate it did not verify. A DOM finding names the source→sink (e.g. `location.search → innerHTML`). Treat every line as a lead to reproduce, not a verdict.

## CONFIRM
Confirmed reflected XSS = the marker lands in an **executable position** and you reproduce **actual JS execution** in a browser (drive `chrome`: submit the PoC, catch the `alert`/`confirm` dialog, or read back a side effect the payload caused — a `fetch` in network logs, a value it wrote to `document.title`). A dalfox `[V]` line raises confidence but is grounds to reproduce, not to report.

**NOT confirmation (downgrade to hypothesis):**
- Marker returns HTML-encoded (`&lt;script&gt;`) or attribute-encoded (`%22`, `&quot;`) — correct output encoding, not XSS.
- Payload present in the raw HTML but the sink is `innerHTML`/`.html()`/`insertAdjacentHTML` — the HTML5 parser inserts `<script>`/`<img onerror>` nodes but does NOT run them; you never saw execution (switch to `<iframe src=javascript:…>` / `<svg onload>` and re-test in `chrome`).
- A WAF/validator returned a different status on `<` — that is WAF noise, not a sink.
- Dalfox `[POC]` (unverified) with no browser reproduction — the string being in the page is not execution.
- Reflection sits inside a JS string or comment that stays escaped — no breakout, no execution.

## PITFALLS
- Dalfox mislabels reflections that a modern framework auto-escapes at render time (React/Astro/Vue) — the string is in the HTTP body but never reaches the DOM as markup; always reproduce in a real browser (`vuln_scanner.sh` prefixes every dalfox line `[POSSIBLE]` for exactly this reason).
- `--deep-domxss` is slow and chatty; use it only after the static reflection is proven, and prefer `chrome` for the actual DOM confirmation.
- Non-unique markers (`test`, `xss`, `alert`) collide with page content and produce phantom hits — always use a random 8+ char marker and diff against the no-marker baseline.
- One param per call. Piping a whole URL list (`dalfox pipe`) is a bulk-scan pattern, not the confirm step this playbook is for.
- A single `'`→403 is the WAF, not SQLi/XSS — don't chase it.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/534-unlocking-reflected-xss-in-the-astro-framework-zhero-web-sec.md` (reflected XSS gated behind SSR conditional, CVE-2025-64764 — why "reflected in body" ≠ "executes"), `82-cameyo-xss.md`.
- Refs: `../claude-bug-bounty/tools/vuln_scanner.sh` (dalfox `pipe --silence --worker --delay`; `[POSSIBLE]` labeling — unconfirmed until in-browser), `../hexstrike-ai/hexstrike_server.py` (`dalfox url --mining-dom --mining-dict --deep-domxss`, worker/blind/custom-payload params), `../Claude-Red/Skills/web/offensive-xss/SKILL.md` (confirm = "browser runs your JavaScript"), `skills/xss-hunting/SKILL.md` (execution-semantics gate + innerHTML no-run rule).
- Tool docs: dalfox usage/command-flags (`dalfox.hahwul.com`) — `-p param:location`, `--deep-domxss`, `--worker`, `--delay`, `--blind`, `--custom-payload`.
