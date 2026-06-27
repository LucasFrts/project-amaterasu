---
name: google-dorks-catalog
description: "High-precision Google/GitHub dork catalog for exposed configs, secrets, credentials, backups, and admin panels — real-world validated, grouped by service type. Use during recon/OSINT to find exposed assets for a target domain without sending traffic to the target."
capability_id: google-dorks-catalog
doc_id: google-dorks-catalog
category: recon
vuln_class: recon
impact_tier: 3
sources:
  - recon-skills/meta/google-dorks-catalog
tags: []
---

# Google Dorks Catalog — Exposed Configs, Secrets & Admin Panels

## When to Use

- During **passive reconnaissance** (Phase 1) on every target
- After crt.sh subdomain enumeration, before any active scanning
- Validated against 100+ real targets
- Zero traffic sent to target — pure passive OSINT

---

## Exposed Configuration & Secret Files

### Critical Environment / Key Files

```
site:{target} "APP_KEY"
site:{target} "DB_PASSWORD"
site:{target} "-----BEGIN RSA PRIVATE KEY-----"
site:{target} filetype:env
site:{target} inurl:git/config
site:{target} intitle:"index of" ".env"
site:{target} "api_key" OR "apikey" OR "secret_key"
site:{target} "firebase" "apiKey"
site:{target} "supabase" "anon" "key"
site:{target} inurl:"/.env" "DB_PASSWORD"
site:{target} "client_secret" "redirect_uris" extension:json
site:{target} "private_key" "client_email" extension:json
```

### All Config Extensions (Broad Sweep)

```
site:{target} ext:log | ext:txt | ext:conf | ext:cnf | ext:ini | ext:env | ext:sh | ext:bak | ext:backup | ext:swp | ext:old | ext:~ | ext:git | ext:svn | ext:htpasswd | ext:htaccess | ext:json
```

Coverage:
- **logs** — tokens, SQL queries, emails in plain text
- **txt/conf/cnf/ini** — server configs, DB hostnames
- **env** — environment variables with live credentials
- **sh** — shell scripts with hardcoded passwords
- **bak/backup/swp/old/~** — backup copies of sensitive files
- **git/svn** — exposed versioned repositories
- **htpasswd/htaccess** — Apache access control with hashed passwords
- **json** — service accounts, Firebase configs, Supabase keys

---

## Service-Specific Dork Patterns

### Supabase

```
site:{target} "supabase.co" "anon_key" OR "SUPABASE_ANON_KEY"
site:{target} "NEXT_PUBLIC_SUPABASE_URL" OR "SUPABASE_SERVICE_ROLE_KEY"
```

### Firebase

```
site:{target} "firebase-adminsdk" "private_key_id" extension:json
site:{target} "firebaseio.com" "apiKey" "authDomain"
```

### AWS Credentials

```
site:{target} "AKIA" filetype:env NOT example NOT test
site:{target} "aws_access_key_id" "aws_secret_access_key"
```

### SendGrid

```
site:{target} "SG." filetype:env NOT example
site:{target} "SENDGRID_API_KEY"
```

### Database Connection Strings

```
site:{target} "mongodb+srv://" "password"
site:{target} "postgresql://" "password" ext:env
site:{target} "mysql://" "password" ext:env
```

### JWT / Auth Secrets

```
site:{target} "JWT_SECRET" OR "jwt_secret" filetype:env
site:{target} "SESSION_SECRET" OR "NEXTAUTH_SECRET"
```

### Third-Party API Keys

```
site:{target} "sk-" filetype:env OR filetype:txt
site:{target} "ghp_" OR "gho_" OR "ghu_"
site:{target} "xoxb-" OR "xoxp-"
```

---

## Admin Panels & Login Pages

```
site:{target} inurl:admin intitle:"Login"
site:{target} inurl:/admin/login
site:{target} inurl:/wp-admin
site:{target} inurl:/phpmyadmin
site:{target} intitle:"Kibana" inurl:5601
site:{target} intitle:"Grafana" inurl:/login
site:{target} inurl:/jenkins intitle:"Dashboard"
site:{target} intitle:"Traefik" inurl:dashboard
```

---

## Exposed Backups & Archives

```
site:{target} intitle:"index of" (backup OR archive OR dump)
site:{target} ext:sql OR ext:dump "INSERT INTO"
site:{target} ext:tar.gz OR ext:zip intitle:"index of"
site:{target} inurl:/backup/ ext:sql
```

---

## GitHub Code Search Patterns

Use with a GitHub personal token (5000 req/hr vs 60 unauthenticated):

```python
headers = {"Authorization": "token GH_TOKEN"}
base = "https://api.github.com/search/code"

# Service-account keys (Firebase/GCP) — ~1 in 30 is valid
params = {"q": '"type": "service_account" "private_key" "project_id"'}

# .env with real credentials (exclude example repos)
params = {"q": 'DB_PASSWORD+DB_HOST+APP_KEY+filename:.env+NOT+example+NOT+your+NOT+test'}

# Supabase URLs + anon keys
params = {"q": 'supabase.co+SUPABASE_URL+SUPABASE_ANON_KEY+NOT+example+NOT+your'}

# AWS access keys
params = {"q": 'AKIA+filename:.env+NOT+example+NOT+your'}

# SendGrid API keys
params = {"q": 'SG.+filename:.env+NOT+example'}

# MongoDB connection strings
params = {"q": 'mongodb+srv://+password+filename:.env'}
```

---

## Certificate SAN Discovery (Bonus Passive Recon)

```bash
openssl s_client -connect {target}:443 -servername {target} </dev/null 2>/dev/null \
  | openssl x509 -noout -ext subjectAltName \
  | grep -oP 'DNS:[^,]+' | cut -d: -f2 | sort -u
```

SANs often reveal internal hostnames not in CT logs.

---

## Pitfalls & Mitigations

| Issue | Solution |
|-------|----------|
| Google rate limits / CAPTCHA | Space out searches, use incognito, rotate IP |
| GitHub API rate limits | Use personal token (5000 req/hr) |
| False positives from example repos | Append `NOT example NOT test NOT your` |
| Cached stale results | Check `cache:` date before escalating |

---

## Verification

```bash
# Probe a candidate .env URL found via dork
curl -sk "https://{target}/.env" | head -5

# Parse a JSON result from GitHub search
python3 -c "import json; d=json.load(open('result.json')); [print(i['html_url']) for i in d['items']]"
```

Real-world reference: SAN discovery on MPF Argentina revealed `fiscales.gob.ar`, `fiscales.gov.ar`, `mpf.gov.ar` — subdomains invisible to standard CT log searches.
