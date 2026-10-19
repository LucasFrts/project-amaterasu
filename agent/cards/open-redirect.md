# CARD: open-redirect

**Oracle:** the app redirects the user to an attacker-controlled external domain
from a parameter — proven by a 30x/JS redirect landing on YOUR domain. Low impact
alone; its value is as a CHAIN link (OAuth token theft, SSRF filter bypass, phishing).

**Top moves (highest signal first):**
1. Redirect params (`next`/`url`/`return`/`redirect`/`dest`/`continue`/`callback`):
   set `https://evil.example` and follow — does it leave the origin?
2. Bypass naive filters: `//evil.example`, `https:evil.example`, `\/\/evil`,
   `https://trusted.com@evil.example`, `https://trusted.com.evil.example`, CRLF,
   whitelisted-substring tricks, `%2f%2f`.
3. CHAIN it (where the real impact is): OAuth/SSO `redirect_uri` → steal the
   code/token; open-redirect to bypass an SSRF allowlist; reflected into a `Location`
   that also enables header injection.

**Confirm, don't theorize:** the browser actually landing on your external domain
from the param (logged). Call out the chain target (OAuth/SSRF) — a bare redirect
is often low-sev, so note impact honestly and pivot to the chain.

**Depth on demand:** `rag_search(source="arsenal", impact="open-redirect")`.
