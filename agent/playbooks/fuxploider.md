---
tool: fuxploider
vuln_classes: [file-upload]
mcp: null   # HUMAN-RUN ONLY — not exposed via MCP, cannot be self-dispatched
tier: 2
profiles: [normal]
---
## WHEN
A file-upload endpoint is reachable and extension/content-type filtering is suspected
(the app accepts uploads but you haven't confirmed whether it blocks executables by
extension, MIME sniffing, or magic-byte check). Not for a first look — try the manual
bypass cases in the `file-upload` skill first; reach for fuxploider when you need
systematic coverage of extension/MIME/double-extension/null-byte variants.

## INVOKE
**HUMAN-RUN ONLY.** This is NOT an MCP tool — there is no `mcp__arsenal__arsenal_fuxploider`
and the hunt agent cannot call it itself. It writes real files to the target server
(that's the whole point: it's confirming whether an uploaded file executes), which is
the "no writes/deletes/spam/DoS" ROE line amaterasu's autonomous loop never crosses on
its own. Surface it as a next step for a human operator to run explicitly:
`python3 -m amaterasu.arsenal.runner run fuxploider --target <upload-url> --confirm
--egress proxy` (from the parent import-root dir). State in your hunt output WHY this
lead needs it (filter behavior you've already observed) so the operator isn't running
it blind.

## READ
fuxploider reports which crafted variant (extension swap, double extension, null-byte,
content-type/magic-byte mismatch) got past the filter and the URL the uploaded file
landed at. A bypass alone isn't impact — you still need the uploaded path to be
web-accessible and (for RCE) executable by the server (PHP/JSP/ASPX engine actually
running the uploaded extension, not just storing it).

## CONFIRM
Confirmed impact = the bypassed file is reachable at a URL AND either (a) it executes
(a webshell-style response, not just the raw file echoed back) or (b) its content type
lets it run client-side against another user (stored XSS via an uploaded SVG/HTML that
a victim later opens). Storage alone, with no reachable/executing path, is a filter
weakness worth noting but not a confirmed finding.

## PITFALLS
- Never let this run unattended against a real bug-bounty target — it writes files;
  clean up test artifacts and confirm scope before each invocation.
- The upload landing elsewhere than it's reachable (private bucket, no public URL) is a
  common false "bypass" — verify the file is actually fetchable before claiming impact.
- Re-check same-origin: an upload bypass on a CDN/subdomain the program excludes from
  scope is out of scope even if the apex itself is in-scope.

## SOURCES
- Catalog: `arsenal/tools.yaml` (`fuxploider` entry — `avoid_when`: "writes test files
  server-side, confirm scope and clean up artifacts").
- Contract: `agent/mcp/arsenal_mcp_server.py` (deliberately absent from `EXPOSED` —
  see the comment there and `CLAUDE.md`'s Safety section for why).
