# CARD: security-misconfig

**Oracle:** a deployment/config weakness gives you access or data you shouldn't
have — proven by reaching the exposed surface (admin console, default creds, open
dashboard, debug mode). An always-on baseline class: broad, low base-confidence —
confirm a CONCRETE exposure, don't report theory.

**Top moves (highest signal first):**
1. Default/weak creds on exposed panels: admin consoles, Jenkins, Grafana, Kibana,
   RabbitMQ, actuator, DB UIs — try documented defaults.
2. Debug/dev mode left on: stack traces, `/debug`, Django DEBUG, `?debug=1`,
   Spring actuator `/env`/`/heapdump`, GraphQL introspection enabled.
3. Open storage / listings: directory listing, public S3/GCS bucket, exposed
   `.git`/backup, unauth admin API.
4. Missing/weak security controls that are DIRECTLY exploitable (not just a missing
   header): CORS creds (see cors), clickjacking on a sensitive action, no-auth endpoint.

**Confirm, don't theorize:** reach the exposed resource (log in with defaults, load
the open dashboard, read the heapdump) — one concrete access, logged. A bare
missing-header/best-practice nit is low/no sev — note and MOVE ON, don't cap budget.

**Depth on demand:** `rag_search(source="arsenal", impact="security-misconfig")`.
