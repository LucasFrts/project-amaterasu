---
name: recon-playbook
description: "End-to-end web recon method — subdomain/asset discovery, JS mining, tech fingerprinting heuristics, rate-limit/evasion notes, and likelihood scoring to prioritise targets. Use via rag_search when mapping a new target's attack surface or deciding which assets are worth deep hunting."
capability_id: recon-playbook
doc_id: recon-playbook
category: recon
vuln_class: recon
impact_tier: 3
sources:
  - recon-skills/meta/recon-playbook
tags: [ssrf]
---

# Recon Playbook

End-to-end web reconnaissance method distilled from mass-scan campaigns across 600+ targets. Defines a 4-phase pipeline, parallel execution limits, rate-limit evasion, and a likelihood scoring system to decide which assets deserve deep hunting.

## When to Use

- Starting a new engagement with an unknown target or a large domain list.
- Prioritising which subdomains or tech stacks to escalate.
- Choosing threading / UA parameters before launching scanners.
- Selecting the next target after a batch filter pass.

---

## Discovery

### Phase 0 — Asset Generation

Collect candidate domains from certificate transparency and sector keywords.

```bash
# crt.sh — wildcard cert enumeration (2s sleep between sectors to avoid rate-limit)
curl -sk "https://crt.sh/?q=%25.TARGET&output=json" | jq -r '.[].name_value' \
  | sed 's/\*\.//g;s/^www\.//' | sort -u > raw_domains.txt

# Subfinder passive enum
subfinder -d TARGET -silent -o subdomains.txt

# Combine and deduplicate
cat raw_domains.txt subdomains.txt | grep -E '^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$' \
  | sort -u > unique_domains.txt
```

### Phase 1 — Live Filter & Tech Detection

```bash
# Fast alive check with tech fingerprinting
httpx -silent -l unique_domains.txt -threads 50 -tech-detect \
      -status-code -title -o alive.txt

# Supplemental CMS detection (httpx may miss some)
# Check /wp-login.php for WordPress; response 200/301/302/403 = WP present
while read url; do
  code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 "$url/wp-login.php")
  [[ "$code" =~ ^(200|301|302|403)$ ]] && echo "$url"
done < alive_urls.txt > wp_targets.txt
```

### JS Mining

JS bundles expose internal endpoints, API keys, S3 buckets, and auth tokens.

```bash
# Extract JS src URLs from page
curl -sk "https://TARGET" | grep -oE 'src="[^"]+\.js[^"]*"' | sed 's/src="//;s/"//'

# Download and grep for secrets
for jsurl in $js_urls; do
  curl -sk "$jsurl" | grep -iE \
    'api[_-]?key|secret|bearer|token|auth|password|s3\.amazonaws|internal\.'
done

# nuclei JS secret templates (broader coverage)
nuclei -u https://TARGET -t ~/nuclei-templates/exposures/tokens/ -silent
```

### Broader Subdomain Enumeration

`subfinder` (Phase 0) misses sources other passive tools catch, and a wildcard
zone with few passive hits needs active brute-force. Run these ALONGSIDE
subfinder, not instead of it — cross-source agreement is itself a signal:

```bash
# Second/third passive sources (different provider mix than subfinder)
assetfinder --subs-only TARGET
findomain --quiet -t TARGET

# Active brute-force — only worth it on a wildcard zone with thin passive results
shuffledns -d TARGET -w subdomains-wordlist.txt -r resolvers.txt -mode bruteforce -silent

# vhost brute-force on one confirmed live host (finds sibling apps behind the same IP)
ffuf -u "http://TARGET/" -H "Host: FUZZ.TARGET" -w subdomains-wordlist.txt -fc 400,401,403,404
```

### Port & Service Scan

Only worth running when Phase 1's tech-detect shows **no WAF/CDN** in front
of the host — a CDN-fronted target's real ports aren't reachable anyway, and
scanning it just burns time and raises noise for zero signal.

```bash
naabu -host TARGET -silent
```

Non-web ports (admin panels, dev databases, forgotten internal services) are
recon-by-domain's blind spot — this is the only checklist step that looks
past 80/443.

Once naabu has open ports, get service/version detail on exactly those
ports (never a blind full-range sweep — noisy, ToS-risky):

```bash
nmap -Pn -n -sV -T4 -p PORT1,PORT2,... TARGET
```

Non-HTTP service versions (databases, admin services) feed the CVE
matcher directly — this is often how a forgotten internal service's known
CVE gets found instead of missed.

### Content Discovery (beyond JS mining)

When the crawl (JS mining above) surfaces little, brute-force what a crawler
can't find — unlinked admin paths, backup files, forgotten exports:

```bash
# Historical URLs (Wayback Machine CDX API directly — different source than gau)
waybackurls TARGET

# Directory/file brute-force — pick one, running all three is redundant
gobuster dir -u https://TARGET -w common-wordlist.txt -q
dirsearch -u https://TARGET -e php,html,js,json,bak,zip -q
```

### Screenshot Triage

Once a batch of hosts is live, capture a structured visual snapshot of
each — cheaper than opening every host by hand, and status/title/tech
data from the same pass tells triage which hosts are actually worth
attention before any manual look:

```bash
gowitness scan single --url TARGET --write-jsonl OUTPUT.jsonl
```

A host bucketed 5xx/403 across a whole subdomain sweep is a strong WAF/
dev-environment signal; a clean 2xx sweep with distinct titles means real,
differentiated app surface worth triaging host-by-host.

### Parameter Mapping

Once an endpoint is confirmed live but has no obvious parameters, hidden
params are frequently where the real injection/IDOR/SSRF surface lives —
crawlers only see what's linked, not what a form or an old API version
still accepts.

```bash
# One endpoint at a time — arjun is not a crawler, feed it URLs from katana/gau first
arjun -u https://TARGET/api/endpoint -oJ /dev/stdout

# Classify already-collected URLs by likely vuln class before hunting them
cat all_urls.txt | gf xss > xss_targets.txt
cat all_urls.txt | gf sqli > sqli_targets.txt
cat all_urls.txt | gf ssrf > ssrf_targets.txt
```

### Vulnerability Baseline

A cheap, always-run pass for known CVEs and common misconfigurations before
manual hunting starts — catches the low-hanging fruit a human would waste
time re-discovering by hand:

```bash
nuclei -l alive.txt -severity medium,high,critical -silent
```

Treat a nuclei hit as a starting signal, not a finding — confirm
exploitability manually before reporting; templates false-positive on
version strings alone.

### Google Dorking (once per program, not per host)

Publicly indexed content a live crawl never touches — exposed backups,
admin panels, leaked docs:

```bash
google-dork APEX_DOMAIN
```

Run this once against the apex early in recon, not per-subdomain — it's
budget-capped (Custom Search free tier) and scoped by `site:APEX_DOMAIN`
in every query, so results are in-scope by construction.

---

## Fingerprinting Heuristics

### Hosting Provider Clustering

Sites sharing a hosting provider share identical vulnerability profiles. Identify host early and batch by provider for parallel efficiency.

| Host | REST Users | CMS Config | CORS | XMLRPC | Recon Depth |
|------|-----------|-----------|------|--------|-------------|
| GoDaddy (no CDN) | Usually exposed | Accessible | Often reflects credentials | Usually open | Full pipeline — everything works |
| Hostinger / Bluehost | Exposed | Accessible | Often reflects | Open | Full pipeline |
| Cloudflare + WP Engine | Blocked (401/403) | Blocked at CDN | May work | Blocked | CORS matrix + JS secrets only |
| SiteGround | Mixed | Often accessible | Mixed | Mixed | Try all, fall back to CORS |
| WP Engine (direct IP) | Blocked | Blocked | Mixed | Blocked | CORS matrix + JS analysis |
| Vercel / Netlify (SPA) | N/A | N/A | Wildcard CORS common | N/A | Source leak scan + JS mining |

**Key insight:** If one host on a provider has CORS credential reflection, all hosts on that provider in the same batch likely have it.

### CMS / Tech Indicators

| Signal | What to check | Tool |
|--------|--------------|------|
| WordPress | `/wp-login.php`, `/wp-json/wp/v2/users`, `/xmlrpc.php` | curl, httpx |
| REST API live | `/wp-json/` returns JSON | curl |
| Open registration | `/wp-login.php?action=register` contains `user_login` field | curl |
| phpinfo exposed | `/info.php` or `/phpinfo.php` showing PHP Version | curl |
| Error logs | `/debug.log`, `/error_log`, `/logs/error.log` — large files | curl -I first |
| Source leaks | `/.env`, `/wp-config.php.bak`, `/backup.sql`, `/.git/config` | curl |

---

## Prioritisation (Likelihood Scoring)

Assign a score to each target based on discovered signals. Use the score to decide escalation depth.

| Signal | Score |
|--------|-------|
| CMS (WordPress) detected | +1 |
| REST API users exposed | +2 per user |
| CORS credential reflection | +3 |
| XMLRPC system.multicall open | +3 |
| Open registration enabled | +2 |
| Source leak verified (content match) | +4 per leak |
| 3+ source leaks | +6 (bonus) |

**Escalation thresholds:**

| Score | Action |
|-------|--------|
| < 3 | Move on — no finding signal |
| 3–5 | Medium priority — document, revisit if batch has gaps |
| ≥ 6 | High priority — escalate to deep hunt (SSRF, plugin CVEs, JS, ports) |
| ≥ 9 | Critical — begin active exploitation immediately |

---

## Rate-Limit & Evasion Notes

### Threading Limits (empirical)

| Operation | Max Threads | Reason |
|-----------|------------|--------|
| HTTP probing (httpx) | 50–100 | I/O bound, minimal block risk |
| CORS testing | 20–30 | Simple HEAD/GET, fast |
| CMS user enum | 10 | JSON parse overhead; curl UA triggers 5% block |
| XMLRPC POST | 5 | Heavier body parse — high block rate if sequential |
| Source leak scan | 20–50 | Multi-path × targets, HEAD/GET |
| JS bundle download | 2–3 | Large files (500KB+), bandwidth bound |
| Error log download | 1 (serial) | Files can exceed 500MB — wait 30s between |

### User-Agent Rotation

| UA | Block Rate | Notes |
|----|-----------|-------|
| Chrome/125 macOS | ~0% | Best overall — use as default |
| Chrome/125 Windows | ~0% | Equivalent to macOS variant |
| curl/8.x | ~5% | Blocked by GoDaddy/Cloudflare |
| Python urllib | ~15% | Blocked by Cloudflare / WP Engine |

### Evasion Techniques

```bash
# Chrome UA (default for all probes)
UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"

# HTTP/1.0 to bypass some WP Engine / CDN rate limits
curl -sk --http1.0 -A "$UA" "https://TARGET/wp-json/wp/v2/users"

# 2–4s jitter between targets (standard for large batches)
sleep $(python3 -c "import random; print(round(random.uniform(2,4),1))")

# Resolve to origin IP, bypassing CDN
curl -sk --resolve "TARGET:443:ORIGIN_IP" "https://TARGET/path"
```

---

## Pitfalls

**Parked/for-sale domains inflate Phase 1 false positives.** A parked domain returns HTTP 200 for every path. Detect early: probe `/robots.txt` and `/.env` — if both return 200 with identical HTML title (e.g. "This domain is for sale"), skip all further checks and remove from batch.

**SPA catch-alls inflate source-leak scores.** Single-page apps return 200 for all unknown paths. Always verify content with pattern matching (`DB_`, `APP_KEY`, `CREATE TABLE`, `PHP Version`, `<?php`) before counting a leak.

**XMLRPC sequential POSTs trigger WAF rate limits.** Use system.multicall (single request = 1000 equivalent attempts) as the escalation probe, not sequential POSTs.

**Parallelism overload.** 50+ concurrent curl requests can trigger WAF blocking. Start at 10 workers and increase gradually while monitoring block rate.

**Phase 3 time budget.** Deep host investigation takes 5–10 minutes per target. Only escalate targets scoring ≥ 6. Spending deep-hunt time on score-3 targets kills throughput.

**crt.sh rate-limiting.** Use ≥ 2s delay between sector queries. Burst queries result in empty JSON responses with no error, silently dropping coverage.

**Error log files can be huge.** A single debug.log can exceed 500MB. Always `curl -I` first for Content-Length before downloading. Skip files > 50MB unless the target is critical.

**Subagent verification gap.** When using parallel sub-tasks, always verify that output files were actually written (check size + line count) — a sub-task can report success while writing nothing or truncating content.

---

## Parallel Execution Strategy (empirical from 9 waves)

### Optimal Threading Limits

| Operation | Max Threads | Reasoning | Block Rate |
|-----------|------------|-----------|------------|
| HTTP probing (httpx) | 50-100 | I/O bound, no rate limiting on default | 0% |
| CORS testing | 20-30 | Simple HEAD/GET requests | 0% |
| WordPress user enum | 10 | JSON parse + output per target | 5% with curl UA |
| XMLRPC method enum | 5 | XML POST + response parse per target | High if sequential |
| Source leak scanning | 20-50 | Multiple paths x targets, HEAD/GET | 5% |
| JS bundle download | 2-3 | Large files (500KB+), bandwidth bound | 0% |
| Error log download | 1 (serial) | HUGE files (896MB observed!) | Wait 30s between |

### UA Rotation (empirical block rates from wave9_playbook)

| User Agent | Block Rate | Notes |
|-----------|-----------|-------|
| Chrome/125 macOS | 0% (0/200) | Best overall — use for all scanning |
| Chrome/125 Windows | 0% (0/200) | Tied with macOS |
| curl/8.4 | 5% (10/200) | Blocked by GoDaddy/Cloudflare |
| Python urllib | 15% (30/200) | Blocked by Cloudflare/WP Engine |

### Rate Limiting Evasion (from 600+ targets)

```bash
# What triggers rate limiting:
# - REST /wp/v2/* x 50/min: Medium likelihood on WP Engine
# - XMLRPC sequential POSTs: High — space them 5s apart
# - XMLRPC system.multicall: Very Low (single req = 1000 attempts — the evasion IS the amplification)

# HTTP/1.0 for WP Engine bypass
curl -sk --http1.0 "https://TARGET/wp-json/wp/v2/users"

# Random 2-4s jitter between targets (wave6 standard)
sleep $(python3 -c "import random; print(round(random.uniform(2,4),1))")

# Rotate User-Agents
USER_AGENTS=(
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15"
)

# Use --resolve to bypass CDN to origin
curl -sk --resolve "TARGET:443:ORIGIN_IP" "https://TARGET/path"
```

Output paths above are generic (`<workdir>/...`) — substitute your run's working directory.

---

> Source: recon-skills/meta/recon-playbook (MIT)
