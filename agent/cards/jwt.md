# CARD: jwt (token attacks)

**Oracle:** you forge or tamper a JWT the server ACCEPTS — proven by acting as
another user / elevated role with a token you crafted. A rejected forgery is not it.

**Top moves (highest signal first):**
1. `alg:none` / `alg:None` / `alg:NONE` — strip the signature; does the server
   accept an unsigned token?
2. Algorithm confusion RS256→HS256: sign with the PUBLIC key as the HMAC secret
   (server verifies HS256 using the RSA public key as secret).
3. Weak HMAC secret: crack HS256 offline (hashcat wordlist) → re-sign with any claims.
4. Claim tampering once you can sign: flip `role`/`isAdmin`/`sub`/`user_id`/`aud`.
5. `kid` injection (path traversal / SQLi to control the key), `jku`/`x5u` pointing
   at your JWKS, expired-token acceptance, missing `exp`/`sig` verification.

**Confirm, don't theorize:** a forged token the server accepts for a privileged
action (logged request + decoded claims), minimal. Use two test accounts you own.
Rejected = drop.

**Depth on demand:** `rag_search(source="arsenal", impact="jwt")`.
