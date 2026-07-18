---
name: attack-patterns-reference
description: "Field-validated catalog of recurring attack patterns to match against a finding — 25 attack patterns (P-01..P-25), 18 WordPress abuse patterns (WP-01..WP-18), and 8 CORS misconfiguration variants (V1..V8). Use during triage/hunt to recognize a known pattern and jump to its exploitation path."
capability_id: attack-patterns-reference
doc_id: attack-patterns-reference
category: methodology
vuln_class: recon
impact_tier: 3
sources:
  - recon-skills/meta/attack-patterns-reference
tags: [rce, ssrf, xss, account-takeover, info-disclosure]
---

# Attack Patterns Reference

Field-validated catalog of 25 attack patterns (P-01..P-25), 18 WordPress abuse patterns (WP-01..WP-18), and 8 CORS misconfiguration variants (V1..V8). Match a finding against an entry to jump directly to the exploitation path and impact class. This is a lookup table — no commands to run.

## General Attack Patterns (P-01..P-25)

| ID | Pattern | Signature | Exploitation | Impact |
|----|---------|-----------|-------------|--------|
| P-01 | WP REST User Enumeration | `GET /wp-json/wp/v2/users` returns user array | Harvest usernames for brute-force or spear-phish | Medium |
| P-02 | CORS Origin Reflection + Credentials | `ACAO: <attacker>` + `ACAC: true` | Load credentialed XHR from evil origin, exfil response | Critical |
| P-03 | CORS Null Origin Trust | `ACAO: null` + `ACAC: true` | Sandboxed iframe sends null-origin credentialed request | High |
| P-04 | CORS Wildcard No Credentials | `ACAO: *`, no `ACAC` | Read public data cross-origin; no cookie theft | Info |
| P-05 | CORS Credentialed Preflight Bypass | OPTIONS returns `ACAC: true` + reflected origin | GET/POST bypasses when OPTIONS succeeds | High |
| P-06 | CORS on Auth-Protected Endpoints | CORS headers on 401/403 endpoints | Cookie exfil even from gated API endpoints | Critical |
| P-07 | XMLRPC multicall Brute Force | `system.multicall` with 100+ `wp.getUsers` calls | 1000x amplification brute-force of WP admin | High |
| P-08 | XMLRPC pingback SSRF | `pingback.ping` with IMDS/localhost as source | Blind SSRF; OOB callback needed for proof | High |
| P-09 | XMLRPC IMDS Role Guessing | `pingback.ping` → IMDSv1 → IAM role enumeration | AWS credential exfil via faultCode=0 + OOB | Critical |
| P-10 | Open Registration → Upload → RCE | Register account, upload PHP shell via `wp.uploadFile` | Webshell → `shell_exec` → full RCE | Critical |
| P-11 | Plugin REST Namespace Brute Force | Brute-force `/wp-json/{plugin}/v1/` namespaces | Discover unauthenticated plugin endpoints | Variable |
| P-12 | Yoast Author Sitemap Enumeration | `author-sitemap.xml` lists author slugs | User enumeration alternative when REST is blocked | Low |
| P-13 | Staging Weaker Security | Staging subdomain has laxer auth/CORS than prod | Exploit staging; findings often apply to prod too | Variable |
| P-14 | Staging WordPress Install Pages | `staging.*/wp-admin/install.php` returns 200 | Full site takeover via fresh WP install | Critical |
| P-15 | Error Log Credential Mining | `/wp-content/debug.log` world-readable | DB passwords, API keys, PII in plaintext | High–Critical |
| P-16 | PHPInfo Exec Function Check | `phpinfo()` page accessible | Confirm `shell_exec`/`system` enabled for RCE chain | High |
| P-17 | Source Leak Mass Scan | `backup.sql`, `.env`, `.git/HEAD` accessible | Dump DB schema, secrets, or full source tree | Critical |
| P-18 | JS Bundle Secret Extraction | API keys, tokens in minified JS | Direct API abuse with the leaked credential | Critical |
| P-19 | MySQL Port 3306 Public | `nmap` finds 3306 open from internet | Brute-force MySQL; dump all databases | Critical |
| P-20 | Internal Microservice Ports Exposed | 8080/8443/6379/9200 reachable externally | Unauthenticated access to internal services | High |
| P-21 | WooCommerce API Presence | `/wp-json/wc/v3/` accessible | Probe orders/customers for PII without auth | Medium |
| P-22 | Elementor 500 Leak | Elementor endpoints return 500 with stack traces | Extract file paths, DB table prefixes, PHP version | Medium |
| P-23 | Same-Hosting Clustering | Reverse IP lookup reveals co-hosted targets | Lateral movement to weaker co-hosted site | Variable |
| P-24 | IAM Role Brute Force via SSRF | XMLRPC pingback → IMDSv1 → role name guessing | AWS role credential theft | Critical |
| P-25 | WP CORS on ALL REST Endpoints | Every `/wp-json/*` reflects origin + ACAC | Broadest attack surface; any API data is stealable | Critical |

## WordPress Abuse Patterns (WP-01..WP-18)

| ID | Pattern | Exact Command | Exploitation | Impact |
|----|---------|---------------|-------------|--------|
| WP-01 | Direct REST user enum | `curl -sk "https://TARGET/wp-json/wp/v2/users" \| jq '.[] \| {id,name,slug}'` | Harvest WP usernames | Medium |
| WP-02 | Auth user info leak | `curl -sk "https://TARGET/wp-json/wp/v2/users?context=edit"` | Grab email/registered date when auth context is open | Medium |
| WP-03 | Yoast sitemap author leak | `curl -sk "https://TARGET/author-sitemap.xml"` | Extract author slugs (usernames) | Low |
| WP-04 | XMLRPC method enum | POST `system.listMethods` to `/xmlrpc.php` | Confirm XMLRPC is active + enumerate available methods | Low |
| WP-05 | XMLRPC multicall BF | POST `system.multicall` with 100+ `wp.getUsers` calls | Bypass per-request rate limits; 1000x brute-force | High |
| WP-06 | XMLRPC pingback SSRF | POST `pingback.ping` targeting IMDS/localhost | Blind SSRF; confirm with OOB callback | High |
| WP-07 | Open registration check | `curl -sk "https://TARGET/wp-login.php?action=register" \| grep -c "user_login"` | Identify sites where attacker can self-register | Variable |
| WP-08 | Plugin namespace discovery | Brute-force 40+ REST namespaces `/wp-json/{plugin}/v1/` | Find undocumented or unauthenticated plugin APIs | Variable |
| WP-09 | Plugin version via readme | `curl -sk "https://TARGET/wp-content/plugins/PLUGIN/readme.txt" \| grep "Stable tag"` | Match version against CVE list | Variable |
| WP-10 | Plugin directory listing | `curl -sk "https://TARGET/wp-content/plugins/PLUGIN/"` | Enumerate plugin files; find exposed configs | Low–Medium |
| WP-11 | Staging takeover | `curl -sk "https://staging.TARGET/wp-admin/install.php"` (body contains "WordPress" + "installation") | Full site seize via fresh install | Critical |
| WP-12 | Debug log exposure | `curl -sk "https://TARGET/wp-content/debug.log"` | Credentials, stack traces, PII in debug output | High |
| WP-13 | Backup file discovery | `curl -sk "https://TARGET/backup.sql"` (verify DDL/DML content, not SPA catch-all) | Full DB dump including password hashes | Critical |
| WP-14 | Site Health endpoint | `curl -sk "https://TARGET/wp-json/wp-site-health/v1"` | Server environment info, active plugins, PHP config | Medium |
| WP-15 | ACF plugin field probe | `curl -sk -o /dev/null -w "%{http_code}" "https://TARGET/wp-json/acf/v3"` | Custom field data; may expose PII or internal config | Medium |
| WP-16 | Redirection plugin log | `curl -sk -o /dev/null -w "%{http_code}" "https://TARGET/wp-json/redirection/v1/log"` | Redirect logs expose internal URL patterns and 404 paths | Low |
| WP-17 | SolidWP Mail log export | `curl -sk -o /dev/null -w "%{http_code}" "https://TARGET/wp-json/solidwp-mail/v1/logs"` | Email log exfil (addresses, subjects, timestamps) | Medium |
| WP-18 | Gravity Forms API | `curl -sk "https://TARGET/wp-json/gf/v2/"` | Form entries with PII if auth not enforced (v2.8+ requires auth) | High |

## CORS Bypass Variants (V1..V8)

| ID | Variant | Detection | Exploitability | Exploitation | Confirmed Target |
|----|---------|-----------|----------------|-------------|-----------------|
| V1 | Origin reflection + creds | `ACAO: evil.com` + `ACAC: true` | Critical | Full credentialed cross-origin read; browser PoC exfils cookies | yardcare.com, restonic.com, toolking.com, wines.com |
| V2 | Null origin reflection | `ACAO: null` + `ACAC: true` | High | Sandboxed iframe sends null-origin request bypassing SOP | familydental.com |
| V3 | Wildcard no creds | `ACAO: *` (no `ACAC`) | Info | Public data readable cross-origin; no session theft | patientportal.com, nothingbundtcakes.com, autobell.com |
| V4 | Credentialed preflight | OPTIONS returns `ACAC: true` + valid origin | High | GET/POST bypass when OPTIONS succeeds; test actual method separately | Multiple WP endpoints |
| V5 | Auth-endpoint CORS | CORS on endpoints returning 401/403 | Critical | Cookie exfil even from auth-gated APIs | restonic.com gf/v2 (401 but ACAO+ACAC reflect) |
| V6 | Multi-origin reflection | Any submitted origin reflected | Critical | Broadest attack surface; any attacker domain works | realpro.com |
| V7 | Plugin-specific CORS | CORS only on plugin namespace, not wp/v2 | Medium | Plugin data exfil; scope limited to that plugin's endpoints | defy.com gravity-pdf/v1 |
| V8 | Staging-only CORS | Production CORS-clean, staging reflects origin | Medium | Staging data exfil; findings may map to prod data model | staging.biglots.com |

## Attack Chain Compositions

| Chain | Steps | Severity | Notes |
|-------|-------|----------|-------|
| CORS Phishing | CORS → browser PoC → data exfil | High | 20+ confirmed targets; trivial to execute |
| CORS + User Enum → ATO | CORS → user list → spear-phish → admin hijack | High–Critical | Requires social engineering step |
| XMLRPC multicall BF | WP-05 → 1000x rate bypass → admin creds | High | Works wherever multicall not disabled |
| SSRF → IMDS → AWS creds | P-08/P-09 → IMDSv1 → IAM role → AWS takeover | Critical | OOB callback mandatory for proof |
| Open Reg → Upload → RCE | WP-07 → P-10 → webshell → shell_exec | Critical | Confirmed: wines.com |
| CORS + Plugin CVE → RCE | P-02/P-06 → WP-08/WP-09 → version → CVE | Critical | Confirmed: toolking.com (SliderRev) |
| Error Log → Creds → Admin | WP-12/P-15 → DB creds → WP login | High | Confirmed: wines.com |
| Staging Takeover | P-13/P-14 → install.php 200 → site seize | Critical | Confirmed: biglots staging |
| MySQL Open + CORS | P-19 → MySQL brute → dump + API exfil | Critical | Confirmed: patientportal.com |
| Yoast Sitemap + XMLRPC | WP-03 → user enum → WP-05 multicall → admin | High | Multiple confirmed targets |

## Failed/Saturated Patterns

1. **Default credential testing** — WordPress auto-generates random passwords since v5.0. admin:admin no longer exists.
2. **.git/HEAD on SPA sites** — catch-all routing returns HTML; verify with `.git/config` content check.
3. **CORS on non-WordPress sites** — All non-WP targets (Next.js, Shopify, Sitecore, Drupal, static) tested CORS-secure.
4. **SliderRev v1 REST exploitation** — v6.x renamed all endpoints; probe both `/sliderrevolution/v1/` AND `/revslider/v1/`.
5. **Google API key exploitation** — Most JS bundle keys are restricted (returned `REQUEST_DENIED`); useful for footprinting only.
6. **Gravity Forms unauth access** — v2.8+ requires authentication; public `/gf/v2/forms` returning entries is over.
7. **IMDS data via pingback** — faultCode 0 confirms reachability but NEVER returns body data; OOB callback required.
8. **WP install page on production** — Only found on STAGING. Production sites block or have already completed setup.

### Non-Standard Pattern: Third-Party CORS Reflection

`ACAO` reflecting a third-party domain (not the attacker's origin, not the target's own domain) indicates a misconfigured third-party integration where the server hardcodes the wrong origin. Not directly exploitable on the target itself, but signals poor CORS hygiene and points at the third-party service as a possible secondary target.

## Sector Attack Matrices

### Tier 1 sectors (highest yield: 15–25% vulnerability rate)

- **Law firms (~25%):** top patterns WP-01 (user enum), P-06 (CORS auth endpoints), P-17 (source leaks). Often hosted on shared platforms with minimal, brochure-style sites; check for staff email exposure.
- **Pest control (~20%):** top patterns WP-01, P-02 (CORS reflection), P-08 (XMLRPC SSRF). Franchise model → many subdomain targets.
- **Landscaping (~20–26%):** top patterns WP-01, P-02, P-17. Highest raw finding count due to sector size; common plugins Elementor, Essential Grid.
- **Pool services (~20–25%):** top patterns WP-01, P-02, P-17 — similar profile to landscaping (small business, DIY WordPress).

### Tier 2 sectors (medium yield: 10–15%)

Dental clinics, gyms, real estate, roofing, HVAC/plumbing, auto repair, photography, funeral homes. Funeral homes in particular show WordPress + user enumeration as the dominant pattern.

### Tier 3 sectors (low/zero yield)

Car dealerships, furniture retail, insurance, travel agencies — larger brands in these sectors are typically behind Cloudflare/WAF (403/429 on all probes); only smaller independent sites in the sector are worth probing, and even those often come back clean.

## Cross-Wave Evolution

| Wave range | New techniques introduced | Key discovery |
|------|---------------|---------------|
| Early | WP-01, WP-04, P-02 | WordPress + CORS is epidemic on shared hosting |
| Mid | Sector recon skills standardized | Consistent skill format across sectors |
| Mid | P-13, P-18, P-11 | Staging is the soft underbelly |
| Late | P-08 (SSRF confirmed), P-15 | Error logs = treasure maps |
| Late | P-09 (IMDS guessing), P-12 | Deep probes beat surface scans |
| Late | P-14 (install pages), P-22 | Forgotten installs = free real estate |
| Current | Full P-01..P-25 catalog | 25 patterns, 18 WP patterns, 8 CORS variants stabilized |

## Pitfalls

- Pattern IDs are internal tracking labels — map to CWE/CVSS for actual reports.
- A pattern match is not a vulnerability; exploitation + impact demonstration are required.
- CORS wildcard (V3) is not submittable alone; chain with data exposure proof.
- Cross-wave evolution means patterns age; pre-2024 patterns may not work on modern WP versions.
- CORS variants require browser PoC confirmation, not just curl header inspection.
- Failed/saturated patterns are tested dead ends — don't revisit without new intelligence.

## Cross-attack chains (bb context)

> Source: recon-skills/chains/cross-attack-chains (MIT)

The catalog above lists *single* patterns. These are field-confirmed **chains** that
wire two or more of those patterns into one critical path — match the ingredients you
have, then execute the path. Chained severity always exceeds the sum of the parts; in a
report, show each step's pattern ID and a PoC that demonstrates the end-to-end impact.

- **Chain A — full server compromise:** `P-02` (CORS cred reflection) exfil users/plugins/config → `P-10` open-registration subscriber account → `P-10` XMLRPC `wp.uploadFile` PHP webshell → RCE → wp-config/MySQL root → pivot. *Minimum: CORS + (Open Reg OR XMLRPC). Critical.*
- **Chain B — PHPInfo RCE:** `P-16` (`phpinfo()` confirms `shell_exec`/`system` enabled) + `P-10` open-registration upload vector → webshell → RCE. *No CORS needed. Critical.*
- **Chain C — plugin-CVE RCE:** `P-02` CORS maps installed plugin versions → match a vulnerable version (`P-11`/Plugin CVE Matrix) → unauthenticated plugin RCE. *Critical.*
- **Chain D — ATO via CORS phishing:** `P-02`/`P-06` (CORS on auth endpoints) harvests admin emails/session data → craft a same-domain phishing page → admin session hijack → full admin ATO. *~80% multi-target hit rate. Critical.*
- **Chain E — data breach via exposed DB + CORS:** open MySQL `3306` (port-service discovery) + `P-02`/`P-04` CORS wildcard → cross-origin read of regulated data (e.g. healthcare PII). *Critical.*
- **Chain F — SSRF to cloud-credential theft:** `P-08` XMLRPC `pingback.ping` blind SSRF → `P-09` point source at IMDSv1 → IAM role enum → AWS credential exfil via OOB callback. *Needs OOB proof. Critical.*
- **Chain I — cross-platform ATO:** XSS in a same-domain non-WP app (e.g. forum/MyBB) → steal the shared-domain `wordpress_logged_in_` cookie → WordPress admin ATO. *Same registrable domain is the bridge. Critical.*
