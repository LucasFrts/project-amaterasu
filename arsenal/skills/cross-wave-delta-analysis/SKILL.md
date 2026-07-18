---
name: cross-wave-delta-analysis
description: "Method for diffing recon waves — classify each asset/finding as NEW, REGRESSION (reappeared after being fixed), or PERSISTENT, to focus re-recon and catch reintroduced bugs. Use via rag_search when re-scanning a target you've hunted before or interpreting subdomain-monitor output."
capability_id: cross-wave-delta-analysis
doc_id: cross-wave-delta-analysis
category: methodology
vuln_class: recon
impact_tier: 3
sources:
  - recon-skills/cross-wave-delta-analysis
tags: []
---

# Cross-Wave Delta Analysis

A methodology for comparing recon output across successive scans of the same target set. Each asset, finding, or service is classified into one of the delta classes below — driving focus toward the highest-signal items rather than re-triaging the entire surface from scratch.

## When to Use

- Running Wave N+1 after a prior Wave N on the same target scope.
- Interpreting output from a continuous subdomain monitor or scheduled recon cron.
- Before writing a report — confirm findings are still valid and have not been patched (regressed) since last observation.
- After a long gap between hunts — catch both new attack surface and re-emerged vulnerabilities.
- When ranking which hosts to revisit first in a time-boxed re-recon session.

## Delta Classes

### NEW (`++`)

An asset or finding that did not appear in any prior wave. Examples: a subdomain discovered for the first time, a port that was closed in previous scans now appearing open, an endpoint that returned 404 before now returning 200.

**Why it matters:** New surface is the freshest attack vector. Developers deploying new services often skip security review. NEW items should be triaged immediately — they may be unprotected by default.

### REGRESSION (`--`)

A finding or service that was accessible (or vulnerable) in an earlier wave but is now blocked, patched, or hardened. Example: XMLRPC returned HTTP 200 in Wave 6 and now returns 405; a CORS credential reflection that disappeared; an open admin panel that now returns 403.

**Why it matters:** Regressions confirm the security team is actively patching — making them the highest-signal class. A service patched between Wave N and Wave N+1 means:
- The vulnerability was real (confirmed exploitable enough to fix).
- A report submitted immediately after re-observation has a strong evidence trail.
- REVERSED regressions (patch removed, service re-exposed) are a red flag for unreliable mitigations — escalate priority.

### PERSISTENT (`==`)

A finding or service unchanged across all waves. Example: an open MySQL port present since Wave 3 still open in Wave 9.

**Why it matters:** Persistence across 3+ waves indicates no patching cadence and likely no active monitoring. These are high-confidence targets — the evidence base is strong and the window is wide. However, persistence also invites false positives: a 200 response may persist while the underlying vulnerability (e.g., XML-RPC multicall) is quietly disabled. Always re-verify the actual vuln, not just the HTTP status.

### CHANGE (`~`)

A finding that mutated but was not blocked. Example: WordPress user count dropped from 10 to 9; a response body changed but the endpoint is still alive.

**Why it matters:** Changes may signal user-facing operations (account deletions, role changes) or partial mitigations. Track them but do not treat as NEW or REGRESSION without further investigation.

### REVERSED (`->`)

A REGRESSION that was later undone — the patched service re-exposed itself. Example: XMLRPC returned 405 in Wave 8 (patched) but is back to 200 in Wave 10.

**Why it matters:** Reversals indicate the mitigation was temporary or incompletely applied (WAF rule removed, plugin update rolled back, infrastructure redeployed without hardening). These targets should be treated as highest priority on re-recon — the defensive posture is unreliable.

## Method: How to Diff Two Recon Waves

1. **Establish wave baseline.** Identify Wave N and Wave N+1 output directories. Both must use the same methodology and tooling — comparing outputs from different scanners produces noise, not signal.

2. **Enumerate comparison fields per target.** For each in-scope host, extract the same structured fields from both waves: open ports, subdomain list, HTTP status on key paths (XMLRPC, CORS probe endpoints, admin panels, sensitive files like `.env`/`info.php`), authentication surfaces, and any previously noted vulnerability states.

3. **Classify per field.** For each (host, field) pair, apply the delta class rules:
   - Field absent in Wave N, present in Wave N+1 → **NEW**
   - Field present/accessible in Wave N, blocked/missing in Wave N+1 → **REGRESSION**
   - Field identical in both waves → **PERSISTENT**
   - Field changed but not absent → **CHANGE**
   - Field was a REGRESSION in a prior wave but is accessible again → **REVERSED**

4. **Flag critical deltas.** Elevate to immediate-action: new open database ports (MySQL 3306, Redis 6379), new CORS credential reflections on any endpoint, new admin/staging subdomains, any REVERSED finding.

5. **Produce a delta table.** One row per (host, field, delta-class, wave-N-state, wave-N+1-state). This becomes the triage input for the next hunt pass.

## What to Act On First

**REGRESSIONS and REVERSALS come first.** A regression is proof the vulnerability was real. If you can capture a screenshot or HTTP response from the vulnerable wave output, you already have partial evidence — submit immediately if the program allows historical evidence, or re-test to confirm persistence before the window closes.

**NEW surface is second.** Unreviewed new endpoints are the freshest attack surface. Assign a specialized hunt agent to each new host/port/subdomain before moving on to PERSISTENT findings.

**PERSISTENT findings with 3+ waves of data are your strongest report foundation.** The evidence trail is long; combine with a fresh PoC to demonstrate continued exploitability.

**CHANGE items are lowest priority** unless the change itself is a vulnerability signal (e.g., a new admin user appearing in the WP user enumeration).

## Fields to Compare Per Target

| Field | How to Check | What Delta Means |
|-------|-------------|------------------|
| XMLRPC status | HTTP status code of POST /xmlrpc.php | 200 -> 405 = REGRESSION (hardened) |
| CORS headers | ACAO + ACAC on all tested endpoints, not just `/wp/v2/users` | Reflecting -> No headers = REGRESSION |
| WP Users | Count from `/wp/v2/users` | Count change = CHANGE (user added/removed) |
| Open ports | nmap or naabu output | New port = NEW (surface expanded) |
| Subdomains | subfinder output | New subs = NEW (recon expansion) |
| Sensitive paths | HTTP status for `.env`, `info.php`, etc. | Previously accessible now 403 = REGRESSION |

## How to Run (per-target delta script)

```bash
WAVE_OLD="<workdir>/deep/waveN"
WAVE_NEW="<workdir>/deep/waveN+1"
OUTDIR="<workdir>/deep/delta"
mkdir -p "$OUTDIR"

for target in $(cat targets.txt); do
  echo "### $target"
  echo "| Check | WaveN | WaveN+1 | Delta |"
  echo "|-------|-------|---------|-------|"

  old_xml=$(grep -A3 "XMLRPC" "$WAVE_OLD/${target}.md" 2>/dev/null | grep -oP 'HTTP \d+' | head -1)
  new_xml=$(grep -A3 "XMLRPC" "$WAVE_NEW/${target}.md" 2>/dev/null | grep -oP 'HTTP \d+' | head -1)
  [ "$old_xml" != "$new_xml" ] && echo "| XMLRPC | $old_xml | $new_xml | DELTA |"

  old_cors=$(grep -i "access-control" "$WAVE_OLD/${target}.md" 2>/dev/null | head -1)
  new_cors=$(grep -i "access-control" "$WAVE_NEW/${target}.md" 2>/dev/null | head -1)
  [ "$old_cors" != "$new_cors" ] && echo "| CORS | $old_cors | $new_cors | DELTA |"

  old_ports=$(grep -oP '\d+/tcp' "$WAVE_OLD/nmap-${target}.txt" 2>/dev/null | tr '\n' ' ')
  new_ports=$(grep -oP '\d+/tcp' "$WAVE_NEW/nmap-${target}.txt" 2>/dev/null | tr '\n' ' ')
  [ "$old_ports" != "$new_ports" ] && echo "| Ports | $old_ports | $new_ports | DELTA |"
done
```

## Real-World Example (wave9 delta, 7 targets)

| Target | Prior wave | New-wave delta | Category |
|--------|-------|-------------|----------|
| target-a.com | XMLRPC 200 (76 methods) | 200->301 redirect | REGRESSION |
| target-a.com | CORS known | Still reflecting | PERSISTENT |
| target-a.com | No ports reported | MySQL 3306 + FTP 21 + IMAP 143 + SMTP 587 OPEN | **NEW** (6 new ports) |
| target-b.com | XMLRPC open | HTTP 405 | REGRESSION |
| target-b.com | NOT documented as CORS target | ALL endpoints reflect | **NEW** (missed 3 prior waves) |
| target-c.com | CORS known | Still reflecting | PERSISTENT |
| target-c.com | No infra | Exchange OWA + SSH 22 + VPN portal | **NEW** (10+ subdomains) |
| target-d.com | Known plugin CVE | CORS discovered on ALL endpoints | **NEW** (missed 3 prior waves) |
| target-e.com | MySQL 3306 open | Still OPEN | PERSISTENT (4 waves!) |
| target-e.com | Port 8080 open | 8081 ALSO open | NEW |

**Key insight:** CORS was missed on two targets across 3 waves because only `/wp/v2/users` was tested. Test ALL endpoints for CORS, not just the users endpoint — the "Fields to Compare" table above should be applied per-endpoint, not per-target.

## Pitfalls

- **False REGRESSION:** A 403 may be transient rate limiting rather than a patch. Retry from multiple IPs and across multiple time windows before classifying as regressed.
- **False PERSISTENT:** A persistent HTTP 200 does not confirm the underlying vulnerability is still present. Re-verify the actual attack path, not just the status code.
- **Coverage drift:** If Wave N+1 tested fewer endpoints than Wave N, apparent regressions may simply be gaps in coverage. Track which paths were tested in each wave.
- **"Not documented" vs "not present":** A finding may have existed in Wave N but was simply missed. Delta analysis cannot distinguish missed findings from true new findings without consistent, comprehensive wave methodology.
- **Timing matters.** Waves must use the same methodology or deltas are meaningless. Don't compare a deep wave to a surface wave.
- **Nmap new ports may be stateful firewalls rather than new services.** Verify with a banner grab before classifying as NEW.

> Source: recon-skills/cross-wave-delta-analysis (MIT)
