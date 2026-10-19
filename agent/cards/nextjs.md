# CARD: nextjs (framework-specific)

**Oracle:** a Next.js-specific weakness yields SSRF, data exposure, auth bypass, or
cache poisoning — proven by the concrete effect. Depth in the skill; pull it.

**Top moves (highest signal first):**
1. Middleware auth bypass (CVE-2025-29927): `x-middleware-subrequest` header to skip
   middleware-enforced auth — test protected routes with the bypass header.
2. SSRF via the image optimizer `/_next/image?url=` → point at internal/metadata.
3. Data exposure: `/_next/data/<buildId>/...json`, `getServerSideProps` leaking
   server-only props, source maps, `__NEXT_DATA__` secrets in the HTML.
4. Open redirect / cache poisoning via unkeyed headers on ISR/edge responses.
5. API routes with missing auth, or SSR path that trusts the Host header.

**Confirm, don't theorize:** the concrete effect (bypassed route, SSRF OOB, leaked
server prop), minimal. STOP at proof.

**Depth on demand (REQUIRED):** `rag_search(source="arsenal", impact="nextjs")` —
the skill carries version→CVE (incl. 29927), optimizer SSRF payloads, data-route map.
