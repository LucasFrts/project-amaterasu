# CARD: idor (broken object-level authorization)

**Oracle:** you read or mutate ANOTHER actor's object by changing an identifier,
and the server returns THEIR private data / accepts the write. Same public object
to everyone is NOT idor — you must show cross-tenant private access.

**Top moves (highest signal first):**
1. Two accounts (A, B). As A, enumerate object ids/refs (numeric, UUID, slug,
   hash, encoded). Then request B's object id while authenticated as A.
2. Hit every id-bearing endpoint: `/api/users/{id}`, `/orders/{id}`, `/files/{k}`,
   GraphQL node(id:), and WRITE paths (PUT/PATCH/DELETE), not just GET.
3. Swap the id in body, query, path, header, and cookie — authz is often checked
   in one place only.
4. Try id-format pivots: sequential guess, UUID leak from another response,
   base64/hashid decode, parameter pollution (`id=A&id=B`).
5. Replay harness: the own/cross/unauth triad — own=200, cross=200 with B's data,
   unauth=also 200 → confirmed. cross=403 → correctly authorized, drop it.

**Confirm, don't theorize:** show A retrieving B's PRIVATE field (not public), log
both requests, STOP. Uniform 403 across the sweep = matured authz, kill it fast.

**Depth on demand:** `rag_search(source="arsenal", impact="idor")` (+ idor-replay).
