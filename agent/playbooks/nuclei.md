---
tool: nuclei
vuln_classes: [ssrf, rce, open-redirect, graphql]
mcp: mcp__arsenal__arsenal_nuclei
tier: 2
profiles: [normal, stealth]
---
## WHEN
Fingerprint named a specific stack/CVE/misconfig lead on ONE url (e.g. Confluence, GitLab, an exposed panel, a version matching a known CVE). Confirm-a-known-pattern, not novel/business-logic bugs, not bulk recon.

## INVOKE
`mcp__arsenal__arsenal_nuclei(target=URL, args=["-tags","apache","-severity","critical,high"])` — non-aggressive, no justification. Aim it TIGHT with tech tags from fingerprint (`-tags wordpress|apache|nginx|<stack>`, ported in `TECH_PARAM_OVERRIDES`) or a specific CVE (`-id CVE-2023-22518`). Normal: `-severity critical,high,medium -c 25`; stealth: `-severity critical,high -c 10`. Keep the template set scoped to the lead — a full tag-less run against one host is slow and floods `[info]` noise. Blind classes (SSRF/RCE OOB): OOB callbacks are unreliable through the rotating egress proxy (`-no-interactsh` in the catalog), so prove those with the `interactsh-client` tool, not nuclei's built-in.

## READ
Each hit is one line: `[<template-id>] [<protocol>] [<severity>] <matched-at-URL> [extractor]`. The **template-id + severity + matched-at** IS the proof object — it names the exact CVE/misconfig template that fired, the severity nuclei assigned, and the URL/param it matched. Read severity first (`critical`/`high`/`medium` = a real matcher condition met; `info`/`low` = fingerprint/exposure detection, not impact). The `[extractor]` field, when present, shows the concrete evidence the matcher pulled (version string, reflected token, error signature). Multiple lines for one host = multiple leads; no lines = the scoped template set did not match (negative for THOSE patterns only).

## CONFIRM
Confirmed = a `high`/`critical` template whose matcher actually exercised the bug (a response-condition matcher, or an OOB interaction), AND you reproduce the template's request by hand and observe the same tell (the CVE response signature, the reflected/executed marker, or an interactsh callback with a unique ID). State the concrete impact the matched CVE grants (RCE, auth-bypass, SSRF read).

**NOT confirmation (downgrade to hypothesis):**
- An `[info]`/`[low]` match — tech-detection, an exposed version banner, a login panel — is presence, not exploitability; software being *present* is not the same as *vulnerable*.
- A version-detection template that only fingerprints the product (no exploit matcher) firing on a version that is actually patched/back-ported — nuclei read the banner, it did not exploit anything.
- A matcher that fired on a WAF page, a soft-404, or a generic error page — reproduce against the real endpoint and diff the baseline before believing it.
- A blind class (SSRF/RCE) with NO interactsh callback — no out-of-band proof means no confirmation; use `interactsh-client` with a unique marker.
- A single non-reproducible hit — re-run the one template; a flap is noise.

## PITFALLS
- Templates only catch KNOWN patterns — a clean nuclei run is NOT "no bugs", just "no known-pattern bugs"; it never replaces manual/business-logic hunting.
- Version/fingerprint templates report what software runs, not that it is exploitable — the #1 source of nuclei false-positive "CVE" reports.
- OOB-dependent templates silently under-report over the egress proxy (`-no-interactsh`); route blind confirmation through `interactsh-client`.
- Untagged full-catalog runs against one host are slow and bury the real hit under `[info]` lines — scope by tag/CVE from the fingerprint.
- One url/lead per call — nuclei against a whole host list is bulk recon, out of this playbook's scope.
- Custom/community templates vary in matcher quality; treat any single line as a lead to reproduce, not a verdict.

## SOURCES
- KB (ProjectDiscovery, the nuclei authors — CVE + template + real exploitation): `knowledge-base/bugbountydaily/posts/358-crushftp-cve-2023-43177-unauthenticated-remote-code-executio.md`, `352-adobe-coldfusion-pre-auth-rce-s-projectdiscovery-blog.md`, `359-zimbra-remote-command-execution-cve-2024-45519-projectdiscov.md`, `351-jetbrains-teamcity-rce-cve-2023-42793-projectdiscovery-blog.md`, `354-atlassian-confluence-server-cve-2023-22518-improper-authoriz.md`.
- Refs: `arsenal/tools.yaml` (nuclei `when_to_use`: known CVEs/creds/misconfigs at critical/high; `avoid_when`: not novel/business-logic, tune severity to avoid info noise; `-no-interactsh` rationale), `agent/tool_playbook.py:TECH_PARAM_OVERRIDES` (`nuclei -tags wordpress|apache|nginx`) + `PARAM_PROFILES` (severity/concurrency per profile), `../claude-bug-bounty/tools/vuln_scanner.sh` (`nuclei -tags sqli -severity medium,high,critical` scoped per-class use), `../hexstrike-ai/hexstrike_server.py` (nuclei tag/severity param profiles).
- Contract: `agent/mcp/arsenal_mcp_server.py` (nuclei EXPOSED non-aggressive: targeted templates on ONE url, matched-template lines returned as proof).
