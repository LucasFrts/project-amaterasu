---
tool: sqlmap
vuln_classes: [sqli]
mcp: mcp__arsenal__arsenal_sqlmap
tier: 2
profiles: [normal, stealth]
---
## WHEN
ONE specific param already showing a SQLi tell (DB-error oracle, boolean true≠false, or a scaling time-delay); tech says SQL backend. Not for site-wide scanning.

## INVOKE
`mcp__arsenal__arsenal_sqlmap(target=URL, justification="<the lead>", args=["-p","id"])` — `justification` is REQUIRED (aggressive tool; empty → refused). The wrapper injects `--batch --level=1 --risk=1` and runs a default-DENY enumeration-safe allowlist. Add a DBMS hint from fingerprint (`--dbms=mysql` for PHP, `--dbms=mssql` for .NET), auth (`--cookie=...`), or POST (`--data="q=x"`). Enumeration-only flags are OK: `--current-user --current-db --is-dba --banner --dbs --tables --columns -D/-T/-C`. Stealth: `--threads=1 --delay=1`. Keep `--level`/`--risk` ≤2 (higher = noisy/lockout). **Refused outright** (say so, don't retry): `--os-shell/--os-cmd`, `--sql-shell`, `--file-read/--file-write`, `--dump-all/--all`, `--tamper`, `--proxy` — row-dump / arbitrary-SQL / OS / file / egress-bypass are not permitted.

## READ
sqlmap prints, per injectable point: `Parameter '<name>' ('<place>') is vulnerable.` then the **injection type(s)** it proved — `boolean-based blind`, `error-based`, `time-based blind`, or `UNION query` — each with the exact `Payload:` it used, and `the back-end DBMS is <MySQL|PostgreSQL|MSSQL|Oracle>`. Read the type first: it tells you the confirmation channel (differential response / DB error / measured delay / reflected UNION column). Enumeration flags then list `available databases`, `Database: <db>` / `Table: <t>` / column names — schema names, NOT row data (the runner blocks dumping). `all tested parameters do not appear to be injectable` = negative. A bare `heuristic (basic) test ... might be injectable` with no confirmed type below it is a hint, not a finding.

## CONFIRM
Confirmed SQLi = sqlmap prints `Parameter ... is vulnerable` with at least one proven type AND you can reproduce its `Payload:` by hand showing a **deterministic differential**: boolean true-page ≠ false-page, a DB error oracle that leaks the engine, a UNION column reflecting `database()`/`@@version`, or a **linearly scaling** time delay (payload `SLEEP(2)` ≈ 2s and `SLEEP(4)` ≈ 4s over the baseline — `vuln_scanner.sh` only marks `[CONFIRMED] SQLI-POC-VERIFIED` when the delay scales linearly). State the DBMS and what data is at risk.

**NOT confirmation (downgrade to hypothesis):**
- A WAF/validator returning `403`/`406`/`500` on a lone `'` — that is the WAF or an unhandled exception, not proof of an injectable query (mirror dalfox's `'`→403 rule).
- A reflected DB error string with NO boolean/time/oracle differential — a verbose error is information disclosure at most, not exploitable SQLi (the sqli skill Gate-0 rates error-only Low).
- A single slow response — one-off latency is noise; require the delay to scale with the sleep value across repeated trials (non-overlapping timings), or an OOB DNS callback with a unique marker.
- sqlmap's `might be injectable` heuristic, or `--technique` output with no `is vulnerable` line — unconfirmed.
- Any success that depended on a refused flag (dump/OS/file) — it never ran; do not report it.

## PITFALLS
- The wrapper is enumeration-only by design: it will NOT dump rows or drop a shell, and it refuses `--tamper`/`--proxy`. Confirm + characterize here; escalate impact narratively, not by forcing banned flags.
- Point at ONE param (`-p`); firing sqlmap at a whole URL/list is bulk scanning — noisy, WAF-tripping, DB-load risk, and out of this playbook's scope.
- Give the `--dbms` hint when fingerprint knows it — blind auto-detection wastes requests and misfires payloads.
- Behind a WAF, sqlmap can report a reflected-error "vulnerability" that is really the WAF echoing your payload; always hand-verify the differential in a browser/`curl`, don't trust the tool line alone.
- Missing session/auth (`--cookie`) makes an authenticated injectable param look clean — supply the captured session.
- `--level`/`--risk` >2 balloons request count and trips lockouts/rate limits for little extra signal at the confirm stage.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/308-waf-bypass-techniques-for-sql-injection-advanced-sql-injecti.md` (why a `'`→WAF-block ≠ SQLi; obfuscation to reach the real oracle), `441-plormbing-your-prisma-orm-with-time-based-attacks-elttam.md` (time-based blind must scale, side-channel proof), `689-keys-to-the-kingdom-anonymous-sql-injection-in-drupal-core-c.md` and `360-hacking-apple-sql-injection-to-remote-code-execution-project.md` (confirmed-injection → real impact), `353-cve-2023-36934-analysis-moveit-transfer-sql-injection-projec.md`.
- Refs: `skills/sqli-hunting/SKILL.md` (Gate-0: error-only = Low; require version/UNION/timing/schema proof + statistical timing gate), `../claude-bug-bounty/tools/vuln_scanner.sh` (`verify_sqli_poc` linear-scaling 1s/2s sleep verifier → `[CONFIRMED]` only on linear delay, else `[POSSIBLE]`), `../hexstrike-ai/hexstrike_server.py` (sqlmap `--batch --level/--risk`, `--dbms`, `--technique` param profiles — ported to `agent/tool_playbook.py:PARAM_PROFILES`/`TECH_PARAM_OVERRIDES`).
- Contract: `agent/mcp/arsenal_mcp_server.py` (`_SQLMAP_SAFE` inject, `_SQLMAP_ALLOW` default-deny allowlist, `_SQLMAP_DENY` refused flags, required `justification`).
