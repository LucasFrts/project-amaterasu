# Technique-KB candidate schema (miners MUST emit exactly this)

Each miner writes ONE JSON file to `tools/technique_kb/_candidates/<source>.json` =
a JSON LIST of entry objects. Every entry object:

```json
{
  "id": "sqli-login-tautology",                      // stable, generic, kebab — NEVER a challenge/target name
  "vuln_class": "sqli",                              // MUST be one canonical token (list below)
  "title": "Auth bypass via SQL tautology in a login field",
  "tech_signature": {
    "surface": ["login","auth","search"],            // free tokens matched against the LEAD (url/path/param/title)
    "backend": ["sql","mysql","postgres"]            // matched against the fingerprint; [] = class-generic
  },
  "injection_points": [{"in":"json-body","field":"email|username"}],  // in ∈ {json-body,form-field,query-param,path-segment,url-fragment,header,cookie,multipart}
  "payloads": ["' OR 1=1--","admin'--"],             // >=1 non-empty string; GENERIC, re-authored (no verbatim copyrighted prose)
  "mutations": ["url-encode","double-encode","case-toggle","comment-variant"],  // optional
  "oracle": {                                        // REQUIRED — how to recognize the exploit fired
    "type": "auth-state-change",                     // MUST be one of the 9 oracle types (list below)
    "signal": "authenticated response without valid creds",
    "detect": {"status_in":[200],"token_in_body":true}  // optional structured hint
  },
  "severity": "high",                                // low|medium|high|critical
  "impact_class": true,                              // true for converters (RCE/CVE/ATO/authz/leak/sqli)
  "waf_bypass": false,
  "chaining": [],                                    // ids of techniques this enables/depends on
  "sources": [{"corpus":"payloadsallthethings","ref":"SQL Injection/README.md"}]  // attribution only
}
```

## Canonical vuln_class tokens (use EXACTLY one of these)
sqli, nosqli, xss, ssti, ssrf, rce, command-injection, xxe, lfi, idor,
auth-bypass, account-takeover, jwt, csrf, cors, open-redirect, host-header,
deserialization, prototype-pollution, info-disclosure, file-upload,
race-condition, business-logic, supply-chain, security-misconfig, graphql

## The 9 oracle types (use EXACTLY one of these)
body-reflection, dom-render, status-delta, auth-state-change, timing-blind,
oob-interaction, error-leak, data-exfil-match, content-diff

## HARD RULES
- GENERIC only. The entry must help on an arbitrary target, not just one benchmark.
- NEVER put a Juice Shop challenge name or target identity in any field
  (no "Bjoern", "Score Board", "juice shop", character names, etc.).
- Re-author payloads/techniques in your own words. Attribution via `sources` only;
  never paste copyrighted solution prose.
- Prefer impact classes (sqli, idor, auth-bypass, ssrf, rce, ssti, xxe, deserialization,
  account-takeover, nosqli, command-injection) and ALWAYS give each a concrete oracle.
