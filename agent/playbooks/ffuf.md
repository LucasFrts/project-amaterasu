---
tool: ffuf
vuln_classes: [lfi]
mcp: mcp__arsenal__arsenal_ffuf
tier: 2
profiles: [normal, stealth]
---
## WHEN
Content/endpoint discovery on ONE promising path when crawling found little — an app root or `/api` base likely hiding admin panels, backups (`.git`, `.env`, `*.bak`), config, or undocumented API roots that become a foothold. Also the LFI workhorse: FUZZ an lfi wordlist into a `?file=`/`?path=` param to find a working traversal. NOT bulk/site-wide recon — one base path per call.

## INVOKE
`mcp__arsenal__arsenal_ffuf(target="https://host/api", args=[])` — template is `ffuf -u {target}/FUZZ -w .../quickhits.txt -mc 200,301,302,401,403 -t 30 -rate 60 -ac -s`; `{target}` is the base and `/FUZZ` is appended, so pass the base path (not a URL with FUZZ). Args append (ffuf is last-wins on scalar flags): swap the wordlist `["-w","<path>"]`, add extensions `["-e",".bak,.old,.zip,.config"]`, tighten with a soft-404 filter `["-fs","1234"]`/`["-fw","57"]`/`["-fr","not found"]`. **LFI:** override the URL to put FUZZ in the param — `args=["-u","https://host/page.php?file=FUZZ","-w","<lfi-wordlist>","-mc","all","-fr","not found"]`. **Stealth** (fragile/WAF'd): `args=["-rate","10","-t","5"]` — low rate, never raise it.

## READ
ffuf (with `-s`) prints one matched path per line; the wrapper parser reads those as hits. Per hit the code matters: `200` = the path served something; `301/302` = a redirect (often a real directory, sometimes a login bounce); `401/403` = the path EXISTS but is access-controlled (a lead for byp4xx/verb-tampering, not open content); `500` = the path errored on your input (sometimes the most interesting — worth a param brute). `-ac` auto-calibrates the soft-404 baseline and suppresses the catch-all; if you still see a flood of same-size 200s, the app is a SPA/catch-all and every "hit" is the same index page. For LFI, a hit is a wordlist entry whose response differs from the `not found`/baseline — i.e., a payload that actually read a file.

## CONFIRM
CONFIRM here = a discovered path/file that returns a **distinct, meaningful response** — a real endpoint, an actually-served sensitive file, or (LFI) a traversal payload that returns file contents (`root:x:0:0` etc.). Content discovery feeds OTHER hunts; a printed path is a target, not a finding.

**NOT confirmation (do not treat as a hit):**
- Mass-200 where every guessed word returns the same size/body — that is a soft-404 / SPA catch-all, not real endpoints (calibrate with `-ac`, then filter by size/words `-fs`/`-fw`; per KB post 521, if `-mc all -ac` still yields many uniform results they're noise).
- A `401`/`403` — the resource exists but you have no access; it's a lead for auth-bypass, NOT open content or a confirmed finding.
- A `301`/`302` to a login page or generic error — a bounce, not content.
- A "found" file (`.git/config`, `backup.zip`) whose body is actually the SPA `index.html` (200 catch-all) — fetch it and confirm it serves the real file before believing it.
- ffuf printing paths ≠ a vuln — each real hit becomes the input to the matching hunt (admin panel → auth, exposed config → info-disclosure, param → injection); an LFI candidate still needs the file-read proven, not just a differing length.

## PITFALLS
- Without soft-404 handling ffuf lies: always keep `-ac`, and add `-fs`/`-fw`/`-fr` when a target returns 200 for everything (the single biggest false-positive source — KB 521).
- One base path per call. Pointing FUZZ at a whole host list is bulk brute-forcing: noisy, WAF-tripping, and out of this lead-scoped playbook.
- `429` in the output means you're rate-limited — the baseline is now poisoned; drop to the stealth `-rate 10 -t 5` and re-run, don't push harder.
- Tune the wordlist to the stack (API vs PHP vs .NET); the default `quickhits.txt` is high-value but generic — a wrong wordlist finds nothing and wastes the run.
- For LFI you MUST move FUZZ into the vulnerable param (override `-u`); the default `{target}/FUZZ` only brute-forces path segments, not param values.
- Content-discovery over the rotating proxy egress is latency-bound; a giant wordlist can hit the tool ceiling — prefer curated lists so partial runs still surface the valuable hits.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/521-ffuf-filters-joseph-thacker.md` (the authoritative ffuf false-positive guide — `-ac` + status-code filtering, why 401/403/429/500 mean what they mean, `-mc all -ac` then inspect the small set), `408-breaking-the-barrier-admin-panel-takeover-worth-3500.md` (ffuf content discovery → hidden admin panel → $3500 takeover: discovery-tool hit becoming the foothold).
- Refs: `skills/lfi-path-traversal/SKILL.md` (`ffuf -u .../page.php?file=FUZZ -w lfi.txt -mc all -fr "not found"` — the param-FUZZ LFI pattern), `skills/idor-hunting/SKILL.md` (`ffuf` sequential-ID enumeration `-mc 200`), `../recon-skills/redteam/web2-recon/SKILL.md` (`-mc`/`-ac`/`-fc` directory + API fuzzing profiles).
- Contract: `agent/mcp/arsenal_mcp_server.py` (`ffuf` EXPOSED entry — non-aggressive, a `_LINE_SCANNERS` line-output tool, args pass through), `arsenal/tools.yaml` (`ffuf` `invoke` with `quickhits.txt -mc 200,301,302,401,403 -t 30 -rate 60 -ac -s`, `avoid_when`: active/high-volume — rate-limit fragile/WAF'd targets).
