# CARD: request-smuggling

**Oracle:** a front-end and back-end disagree on request boundaries, letting you
prepend bytes to ANOTHER user's request or poison the connection — proven by a
controlled, repeatable differential (timing or a captured/poisoned response). NOTE:
telemetry shows this class thrashes (high reprioritize+drop) — timebox it hard.

**Top moves (highest signal first):**
1. CL.TE / TE.CL / TE.TE probes: craft the classic desync and watch for the
   tell-tale delay or a 4xx on the FOLLOWING request (connection poisoned).
2. Use a timing-based detection first (the differential SLEEP) — it's the safest
   confirm and avoids harming other users.
3. HTTP/2 downgrade variants (h2.CL/h2.TE) if the edge is HTTP/2 front, HTTP/1 back.
4. If a desync is confirmed, demonstrate impact minimally (reflect your own second
   request) — do NOT capture other users' live requests.

**Confirm, don't theorize:** a repeatable timing differential from your desync
probe, logged. STOP at the smallest safe proof — this class can harm co-tenants, so
never run a capture that steals real user requests. 2-3 negative probes → MOVE ON.

**Depth on demand:** `rag_search(source="arsenal", impact="request-smuggling")`.
