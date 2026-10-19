# CARD: csrf

**Oracle:** a state-changing request succeeds using ONLY ambient credentials
(cookies) with no unguessable token the attacker can't supply — i.e. a cross-site
page can force the victim's authenticated action. A GET that changes state, or a
POST with no/greppable/reusable anti-CSRF token, is the bug.

**Top moves (highest signal first):**
1. For each state-changing endpoint, strip the CSRF token / Referer / Origin and
   replay with just the session cookie — still 200 + effect = candidate.
2. Token analysis: is it absent, static, reused across accounts, not tied to the
   session, or accepted when blank/removed? Any = bypass.
3. SameSite check: Lax/None cookies + a top-level POST (form) or GET side-effect.
4. Method/content-type flip: JSON endpoint that also accepts
   `application/x-www-form-urlencoded` (simple request, no preflight).
5. Chain: login-CSRF, or CSRF on an email/password change → account takeover
   (higher impact — pivot there).

**Confirm, don't theorize:** a working cross-origin HTML PoC that triggers the
effect with the victim's cookies, logged, STOP. A token that is validated and
session-bound = drop it.

**Depth on demand:** `rag_search(source="arsenal", impact="csrf")`.
