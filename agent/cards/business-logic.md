# CARD: business-logic

**Oracle:** a sequence of LEGITIMATE requests yields value/authority you should
not have — money, credit, quota, entitlement, approval — with no injection and no
malicious byte. The 200 OK IS the bug.

**Top moves (highest signal first):**
1. Map every money/credit/quota/approval flow; capture the full request sequence
   in a real session (browser-use), then replay with ONE mutation at a time.
2. Skip/reorder a step: confirm before pay, ship before authorize, claim before
   eligibility check.
3. Repeat a one-time action: reuse a coupon/referral/withdrawal/signup-bonus token.
4. Tamper amount/quantity/currency: negative, zero, fractional, wrong-currency,
   integer-overflow; price from a cheaper SKU.
5. Race a state transition (double-spend/double-claim) — fire two requests at the
   boundary.
6. Actor swap mid-flow: authorization checked on step N only — change the object
   or account id on step N+1.

**Confirm, don't theorize:** demonstrate value/authority gained with the SMALLEST
reversible step, log the before/after, STOP at proof. Never move real money or
cause irreversible writes. No replayable PoC = hypothesis.

**Depth on demand:** `rag_search(source="arsenal", impact="business-logic")`.
