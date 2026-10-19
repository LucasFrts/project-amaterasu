# CARD: sqli

**Oracle:** you alter the SQL query's logic — proven by a DIFFERENTIAL (boolean
true vs false responses differ), a controlled TIME delay, an error that leaks DB
syntax, or OOB/UNION data. A generic 500 is NOT proof.

**Top moves (highest signal first):**
1. Per injectable param, send a benign differential pair: `' AND 1=1-- -` vs
   `' AND 1=2-- -` (and numeric `1 AND 1=1` / `1 AND 1=2`) — response differs = candidate.
2. Confirm with a bounded time probe (`SLEEP(3)`/`pg_sleep(3)`/`WAITFOR DELAY`) —
   repeatable delay only; one blip is noise.
3. Error-based: break quoting, read the DB dialect from the error, then escalate.
4. UNION when columns align; OOB (DNS) when blind and egress allows.
5. Don't dogpile (telemetry: sqli caps on no_progress) — if 2-3 params show no
   differential after the pair + time probe, move on; depth, not breadth.

**Confirm, don't theorize:** a repeatable differential or time delay tied to YOUR
injected condition, logged both ways, STOP. Never run destructive SQL; sqlmap
needs --confirm and read-only.

**Depth on demand:** `rag_search(source="arsenal", impact="sqli")`.
