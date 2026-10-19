# CARD: xss (reflected / stored / DOM)

**Oracle:** your injected marker EXECUTES as script in the victim's browser — not
merely reflected. Proof = a callback fires (e.g. a unique DNS/HTTP hit) or a JS
sink runs. A reflected-but-encoded value is NOT xss.

**Top moves (highest signal first):**
1. Reflect a unique token in each parameter + header + path segment; grep the
   response for it RAW (unencoded) vs HTML-encoded. Raw reflection in an HTML/JS/
   attribute context = candidate.
2. Context-match the payload to where it lands: HTML body (`<svg onload>`),
   attribute (`" autofocus onfocus=`), JS string (`';`-break), URL (`javascript:`).
3. DOM: trace `location.*`/`postMessage`/`innerHTML`/`eval` sinks in the bundle;
   drive the source in a real browser and watch the sink.
4. Stored: plant in every writable field (profile, filename, comment), then load
   the VIEW page as another context — fire on render.
5. WAF: try the class's known bypasses (case, comment-split, alt event handlers,
   unicode) — but confirm the raw reflection FIRST.

**Confirm, don't theorize:** land one executing payload with a benign marker
callback, screenshot/log it, STOP. No execution = hypothesis, hand to the gate.

**Depth on demand:** `rag_search(source="arsenal", impact="xss")` for the full
174-report playbook (contexts, bypass tables, framework-specific sinks).
