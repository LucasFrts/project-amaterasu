# CARD: cors (misconfiguration)

**Oracle:** the server reflects an attacker origin into
`Access-Control-Allow-Origin` AND sets `Access-Control-Allow-Credentials: true`,
letting a malicious site read the victim's authenticated responses. ACAO without
credentials, or a static/whitelisted origin, is usually NOT exploitable.

**Top moves (highest signal first):**
1. Send `Origin: https://evil.example` to authenticated/sensitive endpoints; check
   if it is reflected in ACAO with `ACAC: true`. Reflected arbitrary origin = bug.
2. Test weak whitelist logic: `Origin: https://victim.com.evil.com`,
   `https://evilvictim.com`, `null` origin, subdomain, `http://` downgrade — any
   accepted-with-credentials = bug.
3. Confirm readability: the endpoint must return secret data (tokens, PII) for the
   victim's session — a CORS hole on a public endpoint is not impactful.
4. Chain `null` origin via a sandboxed iframe if that's what's whitelisted.

**Confirm, don't theorize:** a PoC page from your origin reading the victim's
authenticated response (ACAO reflects you + ACAC true + secret body), logged. No
credentials or no secret body = low/no impact, drop it.

**Depth on demand:** `rag_search(source="arsenal", impact="cors")`.
