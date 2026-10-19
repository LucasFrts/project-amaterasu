# CARD: account-takeover (ATO)

**Oracle:** you gain control of ANOTHER user's account — proven by authenticating
as them or performing an authenticated action on their account you never had
credentials for. A self-account change is not ATO.

**Top moves (highest signal first):**
1. Password reset: token predictable/leaked/reusable/not-bound-to-user; host-header
   poisoning of the reset link; reset for A, complete as B; token in response/referrer.
2. Email/phone change flow: change victim's recovery address without re-auth, or
   skip the verify step; OTP/magic-link reuse or brute (no rate-limit).
3. Account merge / social-login binding: link your OAuth identity to a victim's
   email; pre-account-takeover before they register.
4. Session: fixation, non-rotating token on privilege change, JWT forgery, long-lived
   token that survives password change.
5. MFA: bypass the second factor (remember-device cookie forge, recovery-code
   enumeration, step skip).

**Confirm, don't theorize:** demonstrate access/control of an account that is not
yours with the smallest step (use two test accounts you own), log it, STOP. Never
touch a real third-party account.

**Depth on demand:** `rag_search(source="arsenal", impact="account-takeover")`.
