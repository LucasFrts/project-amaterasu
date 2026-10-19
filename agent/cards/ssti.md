# CARD: ssti (server-side template injection)

**Oracle:** your input is evaluated as a server-side template expression — proven
by a MATH evaluation (`{{7*7}}`→49) that only a template engine would compute, then
escalated to data/RCE. Reflected-but-literal `{{7*7}}` is NOT ssti.

**Top moves (highest signal first):**
1. Inject the polyglot probes per context: `{{7*7}}`, `${7*7}`, `#{7*7}`,
   `<%=7*7%>`, `{7*7}` — a response showing `49` (not the literal) = candidate.
2. Fingerprint the engine from which probe fired (Jinja2, Twig, Freemarker, Velocity,
   ERB, Handlebars) — the exploit path differs per engine.
3. Escalate within the engine: read config/secrets, then to RCE via the engine's
   known sandbox escape (Jinja2 `__class__` chain, Freemarker `Execute`, etc).
4. Email/filename/PDF/report generators and any "templated message" feature are
   prime sinks.

**Confirm, don't theorize:** the evaluated math (49) or a controlled expression
result returned by the server, logged. Escalate to RCE only enough to prove reach,
non-destructively. Literal reflection = XSS territory, not ssti.

**Depth on demand:** `rag_search(source="arsenal", impact="ssti")`.
