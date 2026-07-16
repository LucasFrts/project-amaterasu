---
tool: linkfinder
vuln_classes: [info-disclosure]
mcp: mcp__arsenal__arsenal_linkfinder
tier: 2
profiles: [normal, stealth]
---
## WHEN
Extract endpoints from ONE JS file the hunter already found — a `main.*.js`/vendor bundle likely to embed API paths, internal routes, and admin endpoints the linked UI never navigates to. The classic surface-expansion move: JS mining routinely reveals whole undocumented APIs (and sometimes a separate host) that prime IDOR/authz/injection hunts. One JS file (or a page whose JS to scrape) per call.

## INVOKE
`mcp__arsenal__arsenal_linkfinder(target="https://host/static/js/main.abc123.js", args=[])` — template is `linkfinder -i {target} -o cli`; args append. Point `-i` at a concrete JS URL. To scrape every JS referenced by an HTML page instead, target the page and add `args=["-d"]` (domain mode: pull + parse the page's linked scripts). Filter the regex noise with `args=["-r","^/api"]` (only keep matches under `/api`). Passive (a GET + local regex over the body) — no stealth rate concern, but keep it to one file so the output stays readable.

## READ
linkfinder regexes the JS for quoted strings that look like paths/URLs and prints them one per line (cli). The signal is real server-side routes: `/api/v1/...`, `/internal/...`, `/admin/...`, GraphQL paths, and endpoints that take IDs/params (prime IDOR/authz targets). The noise is everything else the regex also matches — asset paths (`/static/...`, `*.png`, `*.css`, `*.woff`), i18n/locale keys, MIME types, version strings, regex fragments, and minifier variable soup. Read for the handful of plausible API/route strings; cross-reference them against what recon already saw (a path in JS but never in traffic = undocumented surface worth probing).

## CONFIRM
CONFIRM here = an extracted string that is a **real, live server-side endpoint** — it actually responds when requested (not 404), and ideally takes params or returns data — becoming a testable target for another hunt. A regex match in a JS file is a hypothesis about surface, never a finding.

**NOT confirmation (do not treat as an endpoint):**
- Asset paths, filenames, i18n strings, MIME types, and minifier fragments — the regex catches any slash-string; these are false endpoints, not routes.
- An endpoint string that returns 404/dead when requested — a build-time constant, legacy/removed route, or another-environment path; not live surface.
- A template/placeholder path (`/user/${id}`, `/orders/:id`, `` `/api/${ver}/x` ``) — needs the variables resolved and a base applied before it's testable.
- A real live endpoint by itself — it's a lead handed to the IDOR/authz/injection hunt, not a confirmed vuln (finding an admin API path ≠ proving you can call it unauthorized).

## PITFALLS
- Point it at JS (or a page whose JS to scrape with `-d`), not arbitrary HTML — on plain HTML the regex just emits link/asset noise.
- Expect heavy false positives: without `-r` filtering, a big bundle prints hundreds of matches that are mostly assets/i18n/minifier junk — filter to `^/api` (or the app's real prefix) and hand-pick.
- Relative fragments have no host — resolve them against the JS file's origin (and scope-gate) before probing; a bare `/admin` on the wrong host is out of scope.
- Every extracted endpoint still has to be requested and then exploited by another hunt; linkfinder expands surface, it never confirms impact or access.
- Minified/webpack bundles fragment strings across chunks — a single run on one file can miss endpoints split across lazy-loaded chunks; find the other chunks (via katana/gau) and run them too.
- One JS file at a time keeps the regex output reviewable; batching many bundles buries the few real routes in noise.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/39-automating-client-side-path-traversals-discovery.md` (mining JS for endpoints/paths programmatically — the technique and its noise), `227-disclosing-youtube-creator-emails-for-a-20k-bounty.md` (undocumented API endpoints surfaced from front-end code → IDOR-class data exposure), `398-monke-s-guide-to-bug-bounty-methodology.md` (JS-file endpoint extraction as a core surface-expansion step).
- Refs: `skills/web-recon-pipeline/SKILL.md` (`linkfinder -i "<js-url>" -o cli` and `-d` page-scrape mode — the LinkFinder JS-endpoint stage feeding IDOR/auth targets), `../recon-skills/redteam/web2-recon/SKILL.md` (LinkFinder pulling endpoints hidden in JS, paired with gau/katana to find the JS first).
- Contract: `agent/mcp/arsenal_mcp_server.py` (`linkfinder` EXPOSED entry — non-aggressive, args pass through), `arsenal/tools.yaml` (`linkfinder` `invoke: linkfinder -i {target} -o cli`, `safety: passive`, `avoid_when`: point at JS files not arbitrary HTML; pairs with gau/katana to find the JS).
