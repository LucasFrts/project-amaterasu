# CARD: info-disclosure

**Oracle:** the app exposes data/secrets it shouldn't to YOUR privilege level —
proven by retrieving a concrete sensitive artifact (key, token, PII, internal
path, source). NOTE: 84 hunts / ~6% convert in telemetry — it dogpiles and caps;
go for a CONCRETE secret, not generic "verbose error", and move on fast.

**Top moves (highest signal first):**
1. Low-hanging exposed files: `.git/config`, `.env`, `/actuator/env`, `/debug`,
   `phpinfo`, `.DS_Store`, backup `~`/`.bak`/`.old`, swagger/openapi, `/server-status`.
2. Source maps + JS bundles: mine for API keys, internal hosts, endpoints, tokens
   (this is where real leaks hide — not in error pages).
3. Verbose errors/stack traces that leak paths, versions, SQL, internal IPs — only
   impactful if they enable a further attack; note and pivot, don't dwell.
4. Over-broad API responses: an endpoint returning MORE fields than the UI shows
   (other users' email/phone, internal flags) — that overlaps idor, often higher impact.

**Confirm, don't theorize:** a specific retrieved secret/PII with its request,
logged. A generic banner/version is low-value — record and MOVE ON (don't cap the
budget here). Public info is not a finding.

**Depth on demand:** `rag_search(source="arsenal", impact="info-disclosure")`.
