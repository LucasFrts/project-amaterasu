---
tool: arjun
vuln_classes: [idor]
mcp: mcp__arsenal__arsenal_arjun
tier: 2
profiles: [normal, stealth]
---
## WHEN
ONE endpoint that likely accepts parameters the UI never sends — an API route (`/api/v1/orders/123`), a `.php`/handler that already reads one param, or anything whose response hints at server-side branching. You want the hidden `id`/`user`/`file`/`url`/`debug`/`admin` knob that unlocks an IDOR/injection/SSRF the linked UI hides. NOT a crawler and NOT bulk recon — point it at one endpoint at a time (get the endpoint from katana/linkfinder/gau first).

## INVOKE
`mcp__arsenal__arsenal_arjun(target="https://host/api/v1/orders", args=[])` — wrapper template is `arjun -u {target}`; args append. Match how the endpoint takes input: `args=["-m","JSON"]` (JSON body), `["-m","POST"]`, `["-m","GET"]` (default), `["-m","headers"]` (header params). Add auth via the session (arsenal injects the captured `Cookie`/headers) — an authed endpoint scanned anon finds nothing. Stealth = lower concurrency + delay: `args=["-t","2","-d","1","--stable"]` (`--stable` re-tests to cut heuristic false positives on flaky endpoints). Custom list: `["-w","<wordlist>"]`. Do NOT raise threads for speed on fragile/WAF'd hosts.

## READ
arjun replays the endpoint with batches of candidate names and reports the ones whose reflection/status/length/word-count deviates from the calibrated baseline: `Heuristic found a potential post parameter: <name>` then a final `parameters found: name1, name2, ...`. Each name is a **candidate injection point**, tagged by the anomaly that surfaced it (reflected value, changed length, new error, altered status). `No parameters found` = the endpoint ignores unknown input (or is fully static). Read WHICH names came back and pattern-match the class they feed: `id/uid/order/account` → IDOR; `file/path/template/page` → LFI/SSTI; `url/redirect/next/callback` → SSRF/open-redirect; `debug/test/admin/role` → hidden functionality/authz.

## CONFIRM
CONFIRM here = a discovered param that **materially changes the response** (different data, a new status/error showing it was processed, or a distinct reflected sink) AND opens a testable surface for another hunt. arjun finding a name is the START of a lead, never the finding itself — you must re-send the endpoint with and without the param and see the behavior move.

**NOT confirmation (do not treat as a lead):**
- arjun printing a parameter name — that is a candidate, not a vuln. Nothing is confirmed until the matching hunt (IDOR replay / injection / SSRF) exploits it.
- A param that only reflects your own value back with no behavioral change (pure self-reflection) — the anomaly heuristic tripped on echo, not on server-side handling; often WAF/CDN normalization noise.
- A "found" param on an endpoint that returns 200 for *every* guessed name (caching/timing jitter fooled the calibrator) — toggle one by hand; if response is identical with a garbage value, it's a false positive.
- A param that changes the response but only toward a generic validation error with no new surface — reject unless it reveals a real sink.

## PITFALLS
- Feed it ONE endpoint. Arjun is not a crawler; firing it at a host root wastes the ~26k-name wordlist on a page that reads nothing.
- Wrong `-m` misses everything: a JSON API scanned as GET query-string finds no params — set `-m JSON`/`-m POST` to the endpoint's real content type.
- Missing auth makes an authenticated endpoint look empty — rely on the session's injected `Cookie`/headers (scan the endpoint the way a logged-in user hits it).
- Flaky endpoints (rotating tokens, per-request nonces, dynamic timestamps) create false positives; add `--stable` so arjun confirms anomalies across repeats.
- High concurrency trips WAF/rate-limits and poisons the baseline (429s read as anomalies) — keep `-t` low with `-d` on sensitive targets.
- Every hit still has to be exploited by another hunt; arjun expands surface, it never confirms impact.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/227-disclosing-youtube-creator-emails-for-a-20k-bounty.md` (hidden/undocumented API params → data-exposure IDOR — the exact arjun→IDOR chain), `217-hidden-oauth-attack-vectors.md` (hidden `redirect_uri`/`response_mode`-style params the UI never shows → auth attack), `398-monke-s-guide-to-bug-bounty-methodology.md` (param discovery's place in the methodology, and re-testing each hit).
- Refs: `skills/idor-hunting/SKILL.md` (arjun-discovered `id`/`order` params → sequential-ID IDOR replay — where these hits go), `../recon-skills/redteam/web2-recon/SKILL.md` (arjun as the param-mapping stage feeding injection/IDOR), `../recon-skills/redteam/hunt-idor/SKILL.md`.
- Contract: `agent/mcp/arsenal_mcp_server.py` (`arjun` EXPOSED entry — non-aggressive, no justification, args pass through), `arsenal/tools.yaml` (`arjun` `invoke: arjun -u {target}`, `when_to_use`/`avoid_when`: one endpoint at a time, not a crawler).
