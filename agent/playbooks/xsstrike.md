---
tool: xsstrike
vuln_classes: [xss]
mcp: mcp__arsenal__arsenal_xsstrike
tier: 2
profiles: [normal, stealth]
---
## WHEN
Second opinion when dalfox is inconclusive (WAF/context).

## INVOKE
`mcp__arsenal__arsenal_xsstrike(target=URL, args=["--params"])`; stealth: `--skip-dom`.

## READ
XSStrike streams its reasoning: `WAF Status` (detected/none and which vendor), the **reflection context** it parsed (`HTML`, `attribute`, `script`, `comment`), an efficiency-scored payload list, and for each candidate a `Payload:`, `Efficiency:` (0-100, its confidence the payload fires in that context), and `Confidence:` line. A payload at `Efficiency: 100` means it broke out of the detected context and evaded the observed filter — that is the one to reproduce. The DOM module (unless `--skip-dom`) prints source→sink pairs it found in the page's JS. Read the context + efficiency together: a high-efficiency payload in `script` context is a different (and often stronger) lead than one in `HTML` context.

## CONFIRM
Confirmed = you take XSStrike's highest-efficiency payload, replay it in a real browser (`chrome`), and **observe execution** — a caught `alert`/`confirm` dialog or a readable side effect (network `fetch`, `document.title` write) in the target origin. XSStrike's efficiency score is a generator heuristic, not proof.

**NOT confirmation (downgrade to hypothesis):**
- A high `Efficiency:`/`Confidence:` number with no browser reproduction — the score models the payload, it did not run it.
- WAF `blocked` on your `<`/`"` — that is the filter working, not a finding; only a payload that *evaded* it and executed counts.
- Payload echoed unencoded but inside a context that neutralizes it (HTML comment, already-escaped JS string, encoded attribute) — reflected ≠ executed.
- A DOM source→sink pair reported by the DOM module with no live trigger — that is a candidate to drive in `chrome`, not a confirmed sink.
- `<script>` reflected as `&lt;script&gt;` — escaping, not XSS.

## PITFALLS
- XSStrike is slower and noisier than dalfox — one WAF-detection burst can trip rate limits; use stealth args on fragile hosts and never add `--crawl`.
- Its WAF fingerprinting can false-positive on generic CDNs (Cloudflare in front of an app with no WAF rules) and then over-obfuscate payloads that a simpler dalfox payload would have confirmed — if XSStrike stalls, retry the plain payload manually.
- The DOM parser is a handmade JS parser; it misses sinks reached only after async/framework hydration — a clean DOM report does NOT rule out DOM XSS. Confirm client-side sinks with `chrome`, not XSStrike alone.
- Efficiency 100 in `script` context often needs the exact quote/brace balance of the surrounding JS; copy the reflected context from the response, don't trust the payload blindly.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/327-exploring-the-dompurify-library-bypasses-and-fixes-1-2-tags.md` (sanitizer/context bypasses — why context-aware fuzzing matters), `534-unlocking-reflected-xss-in-the-astro-framework-zhero-web-sec.md` (context-gated reflected XSS).
- Refs: `arsenal/tools.yaml` (xsstrike `when_to_use`: "second-opinion engine on a specific param … context-aware fuzzing and WAF-aware payload generation", `avoid_when`: "slower and chattier than dalfox"), `../hexstrike-ai/hexstrike_server.py` (xsstrike as the dalfox XSS alternative), `../Claude-Red/Skills/web/offensive-xss/SKILL.md` (WAF/filter-bypass checklist), `skills/xss-hunting/SKILL.md` (marker discipline + execution bar).
- Tool docs: XSStrike wiki usage (`github.com/s0md3v/XSStrike`) — `-u`, `--params`, `--crawl`, `--skip-dom`, `--blind`, context analysis + WAF detection/evasion.
