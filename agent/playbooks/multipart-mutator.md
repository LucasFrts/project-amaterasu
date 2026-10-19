---
tool: multipart-mutator
vuln_classes: [file-upload]
mcp: null   # HUMAN-RUN ONLY — not exposed via MCP, cannot be self-dispatched
tier: 2
profiles: [normal]
---
## WHEN
fuxploider's extension/MIME checks passed (filter looks solid) but the upload is
multipart/form-data and you suspect a parser-level quirk — boundary confusion, a
filename encoded to dodge a regex, or a Content-Type claimed in the part header that
disagrees with the actual bytes. Narrower and more surgical than fuxploider; reach for
it when the filter is clearly parsing the multipart structure itself, not just the
extension.

## INVOKE
**HUMAN-RUN ONLY**, same as fuxploider — no MCP exposure, writes real files server-side.
`python3 -m amaterasu.arsenal.runner run multipart-mutator --target <upload-url>
--confirm --egress proxy`. State the specific parser behavior you're testing (which
boundary/filename/content-type mutation) in your hunt output before suggesting it.

## READ
Reports which mutated multipart structure (boundary variant, filename encoding,
content-type/byte mismatch) the server accepted that a well-formed request didn't, and
where the resulting file landed.

## CONFIRM
Same bar as fuxploider: the mutated upload must land at a reachable, and for RCE-grade
impact executing, URL. A parser accepting a malformed-but-harmless mutation with no
reachable consequence is a robustness note, not a finding.

## PITFALLS
- Writes files server-side — confirm scope, clean up test artifacts.
- Easy to confuse "parser accepted a weird multipart structure" with "filter bypassed" —
  re-verify the SAME bypass also clears whatever extension/content-type check fuxploider
  already tested; a parser quirk that still gets caught downstream isn't a bypass.

## SOURCES
- Catalog: `arsenal/tools.yaml` (`multipart-mutator` entry — writes test files
  server-side, same caveat as fuxploider).
- Contract: `agent/mcp/arsenal_mcp_server.py` (deliberately absent from `EXPOSED`).
