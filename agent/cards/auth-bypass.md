# CARD: auth-bypass

**Oracle:** you reach a protected resource or action WITHOUT valid credentials for
it — an unauth request succeeds, or a low-priv actor performs a high-priv action.
Proof = the privileged response/effect with your unprivileged (or absent) identity.

**Top moves (highest signal first):**
1. Hit protected endpoints with NO token / expired token / another user's token —
   does the server actually enforce? Check WRITE verbs, not just GET.
2. Force-browse admin/internal paths directly (skip the UI gate): `/admin`,
   `/api/internal`, `/actuator`, debug routes.
3. Tamper the authz signal: role/claim in JWT (alg=none, kid, weak secret), a
   `isAdmin`/`role` field in the body, an `X-Forwarded-*`/`X-Original-URL` header
   that flips a gateway decision.
4. Step-skip: reach the post-auth state without completing auth (OAuth `state`,
   SSO `valid` param, password-reset token reuse, email-verify skip).
5. 403-vs-200 matrix across identities (unauth / low / high) on every sensitive
   route — a 200 where a 403 is due is the finding.

**Confirm, don't theorize:** show the privileged effect with the wrong/absent
identity, log request+response, STOP. Uniform enforcement = drop it.

**Depth on demand:** `rag_search(source="arsenal", impact="auth-bypass")`.
