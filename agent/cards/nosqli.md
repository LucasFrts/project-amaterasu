# CARD: nosqli

**Oracle:** you alter a NoSQL (Mongo/etc) query's logic — proven by an auth
bypass, a boolean differential, or operator injection returning data you shouldn't
see. A generic error is not proof.

**Top moves (highest signal first):**
1. Operator injection in JSON bodies: `{"user":"x","pass":{"$ne":null}}`,
   `{"$gt":""}`, `{"$regex":"^a"}` — auth bypass or data exfil via differential.
2. Query-string variant: `user[$ne]=&pass[$ne]=` where params map to objects.
3. Boolean blind: `$regex` prefix-oracle to extract values char-by-char (repeatable
   true/false responses).
4. `$where`/JS injection if the endpoint evaluates server-side JS.
5. Auth endpoints and search/filter params are the richest — target those first.

**Confirm, don't theorize:** a login bypass (logged in as a user without the
password) or a repeatable boolean differential tied to your operator, STOP. Noise =
drop. Never mass-extract real PII — prove the oracle on one field and stop.

**Depth on demand:** `rag_search(source="arsenal", impact="nosqli")`.
