# CARD: ssrf

**Oracle:** you make the SERVER issue a request to a destination YOU choose —
proven by an OOB callback (DNS/HTTP hit from the target's egress IP) or by the
server returning internal-only content. A client-side fetch is not ssrf.

**Top moves (highest signal first):**
1. Every param that takes a URL/host/path/webhook/image/pdf/redirect/xml — point
   it at a unique OOB collaborator token; watch for a hit FROM the server.
2. If no OOB: aim at internal targets — `169.254.169.254` (cloud metadata),
   `127.0.0.1:<port>`, internal hostnames — and diff the response.
3. Bypass filters: alternate IP encodings (decimal/octal/hex), DNS rebinding,
   `[::]`, `@`-userinfo, open-redirect chain, blob/gopher/file schemes.
4. Blind ssrf → escalate to metadata creds or internal service interaction only
   enough to PROVE reach.

**Confirm, don't theorize:** an OOB hit from the server's IP (log the collaborator
record) or internal content returned, STOP. A callback your own client made is NOT
proof — it must originate from the target.

**Depth on demand:** `rag_search(source="arsenal", impact="ssrf")`.
