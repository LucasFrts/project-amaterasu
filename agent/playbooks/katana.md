---
tool: katana
vuln_classes: [info-disclosure]
mcp: mcp__arsenal__arsenal_katana
tier: 2
profiles: [normal, stealth]
---
## WHEN
Crawl ONE live app on a lead to build its endpoint/param map — when the surface is thin (root guesses only) and you need the real routes, forms, and JS-referenced API paths the hunter can then hit. Feeds arjun/ffuf/dalfox/nuclei/IDOR. One app per call, not a domain sweep.

## INVOKE
`mcp__arsenal__arsenal_katana(target="https://host", args=["-d","3","-jc","-kf","all"])` — template already sets `-silent` + browser `User-Agent`/`Accept` headers (a bare crawler gets 403/406 from CDN origins and harvests nothing); args append. Core lead crawl: `-d 3` (depth), `-jc` (parse endpoints out of JS — key for API discovery), `-kf all` (robots.txt/sitemap), `-fx` (extract form fields/params). JS-router SPA that returns an empty shell to `-jc`: add `-headless` (heavier; drives in-container chromium). **Stealth** (fragile/WAF'd): `args=["-d","2","-jc","-rl","10","-c","5"]` — rate-limit + low concurrency; never crank depth/concurrency for speed.

## READ
katana emits one discovered URL per line — routes, static assets, and (with `-jc`) endpoints pulled from JS bundles; with `-fx` it also surfaces form action URLs and their field names. Read it as a **surface map**, not results: cluster by path prefix (`/api/...`, `/admin/...`, `/internal/...`), pull URLs that carry query params (candidate injection/IDOR points), and note JS-only API paths the linked UI never navigates to. Static assets (`.css/.js/.png/.woff`), analytics beacons, and any out-of-scope/third-party host in the output are crawl noise to drop before feeding the next hunt.

## CONFIRM
katana is a crawler — it CONFIRMS nothing. Its output is candidate surface that must be handed to the matching hunt (arjun for params, ffuf for gaps, dalfox/nuclei/IDOR-replay for the actual test). "Katana printed the URL" is never a finding.

**NOT confirmation (do not treat as a lead by itself):**
- A crawled URL — it's a surface item to route to a hunt, not proof of anything.
- Client-side-only routes (SPA hash/history routes) that katana pulled from JS but that have no server-side handler — request them; a 404 means dead surface, not an endpoint.
- Params seen in crawled URLs — candidate injection points, unconfirmed until a hunt exploits them.
- A JS-referenced API path that is a build-time constant / dead legacy route — verify it responds before treating it as live.
- Anything on an out-of-scope or third-party host that appears in the crawl — scope-gate it out; it must not become a lead.

## PITFALLS
- One app per call. Feeding katana a host list is bulk recon — noisy and out of this lead-scoped playbook; use it to go DEEP on one promising app.
- Without the browser headers (already in the template) CDN-fronted origins 403 the crawler → zero endpoints; don't strip them.
- `-headless` drives a real browser: heavier, slower, and only worth it for JS-router SPAs that yield nothing to `-jc` — prefer `-jc` first and confirm the egress path covers the headless traffic before relying on it.
- Depth is quadratic: `-d 5` on a big app can blow the tool time ceiling and hammer the target — keep `-d 2-3` and rate-limit (`-rl`) on fragile hosts.
- The crawl mixes assets, third-party, and duplicate/normalized URLs — filter (and scope-gate) before handing to a hunt, or you burn hunts on noise.
- Authenticated surface needs the session cookies (arsenal injects them via `header_flag`); an anon crawl of a logged-in app maps only the public shell.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/398-monke-s-guide-to-bug-bounty-methodology.md` (crawl → endpoint/JS map as the surface-expansion stage that feeds every later hunt), `227-disclosing-youtube-creator-emails-for-a-20k-bounty.md` (undocumented API endpoints reached by mapping app/JS traffic → the high-value routes a crawl surfaces).
- Refs: `skills/web-recon-pipeline/SKILL.md` (`katana -d 3 -jc -kf all -silent` — the exact deep-crawl profile and where its URLs flow), `../recon-skills/redteam/web2-recon/SKILL.md` (katana feeding arjun/ffuf/dalfox/nuclei; `-jc`/`-kf all` semantics).
- Contract: `agent/mcp/arsenal_mcp_server.py` (`katana` EXPOSED entry — non-aggressive, args pass through), `arsenal/tools.yaml` (`katana` `invoke` with `-silent` + browser headers + `header_flag: -H`, `safety: passive`, `what_for`: a live endpoint/param map feeding arjun/ffuf/dalfox/nuclei; `avoid_when`: sends live requests — respect rate limits).
