# CARD: host-header (injection)

**Oracle:** the app trusts the attacker-controlled `Host` (or `X-Forwarded-Host`)
to build a URL, route a request, or key a cache — proven by your injected host
appearing in a security-relevant sink (reset link, redirect, cache key, SSRF).

**Top moves (highest signal first):**
1. Send a spoofed `Host:` / `X-Forwarded-Host:` / `X-Host:` and grep the response +
   any out-of-band artifact (password-reset email link, absolute redirect, OG tags).
2. Password-reset poisoning: trigger a reset with a spoofed host → the token link
   points at YOUR host = account-takeover-grade (pivot to ATO impact).
3. Cache poisoning: if the host (or an unkeyed header) reflects into a cached
   response, poison it for other users (see web-cache-poisoning).
4. Routing/SSRF: a spoofed host that reaches an internal vhost or bypasses auth.
5. Dual `Host` headers / absolute-URI request line to split front/back parsing.

**Confirm, don't theorize:** your spoofed host landing in a reset link / redirect /
cache key, logged, minimal. A reflected-but-inert host is a hypothesis. STOP at proof.

**Depth on demand:** `rag_search(source="arsenal", impact="host-header")`.
