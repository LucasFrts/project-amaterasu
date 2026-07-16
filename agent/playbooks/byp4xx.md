---
tool: byp4xx
vuln_classes: [auth-bypass]
mcp: mcp__arsenal__arsenal_byp4xx
tier: 2
profiles: [normal, stealth]
---
## WHEN
ONE specific URL that returns `401`/`403` (or a WAF block) AND you have reason to believe it fronts something restricted — an admin/internal/API path you found via ffuf/katana/JS-mining. Use it to test whether the access control is enforced consistently. Not a discovery tool — find the forbidden path first.

## INVOKE
`mcp__arsenal__arsenal_byp4xx(target="https://host/forbidden-path", args=[...])` — `target` is the ONE forbidden URL (underlying CLI is lobuhi/byp4xx: `byp4xx <url>`). Non-aggressive, no `justification`; egress + scope gate are applied by the runner. Bare `target` runs the full battery: verb tampering (GET/POST/PUT/TRACE/…), bypass headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Custom-IP-Authorization`, …), path mutations (`/`, `/.`, `//`, `/%2e/`, `..;/`, `%20`/`%09`/`%00` suffixes), case-swapping, extensions, and User-Agents. Useful args: `--all` (verbose — show ALL status codes, not just the default 2xx/3xx so you can see near-hits); `-t <n>` threads / `--rate <n>` req-s to stay under a rate limit (stealth: `-t 1 --rate 5`); scope the technique set with exclusions — `-xUA` (skip UA), `-xX` (skip extensions), `-xB` (skip #bugbountytips), and `-xD` to SKIP the default-credentials module (it sends login attempts — drop it when lockout/noise is a risk). Do NOT pass `-x <ip:port>` (curl proxy — bypasses the egress gate).

## READ
byp4xx prints one line per attempt: the technique (verb / header / path payload) with the resulting HTTP `status` and response `length`. By default only `2xx`/`3xx` are shown — a `200`/`302` line where the baseline was `403` is the candidate bypass; note EXACTLY which mutation produced it (e.g. `X-Original-URL: /admin` → 200, or `/admin/.` → 200). With `--all`, also read `length`: a `200` whose body length equals the generic error/login page is a soft pass, not real access. No non-403 line across the whole battery = the control held (negative). A `301`/`302` to `/login` is a redirect to auth, not a bypass.

## CONFIRM
Confirmed = a bypass mutation returns `200` AND the body contains the PRIVILEGED content the `403` was protecting — the admin page markup, the internal API JSON, the restricted record — reproducible by hand (curl/burp) with that exact header/method/path. State the mutation and quote the privileged content you now reach.

**NOT confirmation (downgrade to hypothesis):**
- A `200` that returns a soft-404, the generic error page, an empty body, or the same login/marketing page — status `200` ≠ access; diff the body against the real error page and against an authenticated baseline (bb-methodology: a bypass must yield the protected resource).
- A `302`/`301` to `/login` or the SSO IdP — that is the access control working, not a bypass.
- `X-Forwarded-For`/`X-Original-URL` changing the response only because the app reflects the header (open-redirect / cache tell), with no privileged data returned — reflection is not authorization bypass.
- A bypass that only reaches a PUBLIC endpoint the 403 wasn't actually guarding (misidentified baseline) — re-confirm the path is genuinely restricted for an anon user first.
- The default-credentials module "logging in" — that is weak-creds, a different finding; don't fold it into an access-control-bypass claim without the creds actually granting privileged access.

## PITFALLS
- Point at ONE restricted URL; byp4xx is confirmation, not recon (tools.yaml `avoid_when`: find the 403 first via ffuf/katana).
- Trust the BODY, not the status line — many WAFs/apps return `200` with a block/soft-404 page; always diff against the real error page and an authenticated view.
- Verify the baseline is truly `403` for an unauthenticated request before running — a path that is `403` only without a valid session is normal, and a "bypass" there is meaningless.
- `-x` (curl proxy) routes around the egress gate — never use it; the runner already threads egress.
- Header tricks (`X-Original-URL`/`X-Rewrite-URL`) work against specific reverse proxies (nginx/IIS/Apache) — a hit is proxy-path-rewriting; characterize which tier is fooled, don't over-claim app-wide.
- The default-creds and #bugbountytips modules add request volume — on rate-limited/lockout-prone targets use `--rate` + `-xD`.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/593-0day-speedrun-openflagr-1-1-18-authentication-bypass.md` (Basic-Auth-fronted path bypassed to reach protected functionality — the "bypass must reach the protected resource" bar), `383-from-zero-to-hero-part-1-bypassing-intel-dcm-s-authenticatio.md` (auth/access-control bypass → real privileged access), `401-the-butterfly-effect-turning-overlooked-misconfigurations-in.md` (misconfig-driven access to endpoints thought locked).
- Refs: `../recon-skills/redteam/bb-methodology/SKILL.md` (Exploit:403 → `byp4xx`/`nomore403`, "20+ bypass techniques automated"), `../recon-skills/redteam/hunt-api-misconfig/SKILL.md` (HTTP verb tampering, `X-HTTP-Method-Override`, `X-Original-URL`/`X-Forwarded-*` header injection against 401/403 APIs), `skills/auth-bypass/SKILL.md` (broken-access-control discipline: prove a privileged action, not just a login).
- Contract: `agent/mcp/arsenal_mcp_server.py` (`byp4xx` EXPOSED entry — non-aggressive, `_run` fail-closed on `AMATERASU_SCOPE_FILE`, egress threaded via `run_tool`), `arsenal/tools.yaml` (`byp4xx` `invoke: "byp4xx {target}"`, `avoid_when: only useful against an actually-restricted URL; not a discovery tool`).
