# CARD: race-condition

**Oracle:** two+ concurrent requests at a state boundary produce an effect a single
request can't — proven by a repeatable over-limit outcome (double-spend, double-
claim, limit bypass). A single success is not a race.

**Top moves (highest signal first):**
1. Target check-then-act flows: coupon/gift-card redeem, withdrawal/transfer,
   vote/like, invite/referral, stock/seat reservation, "apply once" actions.
2. Fire N parallel identical requests at the exact transition (single-packet attack
   / last-byte sync via the replay harness) — look for M>1 successes where 1 is allowed.
3. TOCTOU on balance/quota: spend the same balance twice before it decrements.
4. Limit-overrun: N concurrent requests slip past a per-request rate/amount cap.

**Confirm, don't theorize:** a repeatable result impossible serially (e.g. balance
spent twice, coupon applied N×), logged, with the SMALLEST reversible effect on
accounts you own. Never move real money or cause irreversible side effects. One
lucky success is not proof — show it repeats.

**Depth on demand:** `rag_search(source="arsenal", impact="race-condition")`.
