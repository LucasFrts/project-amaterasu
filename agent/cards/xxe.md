# CARD: xxe (XML external entity)

**Oracle:** the XML parser resolves an external entity you defined — proven by an
OOB callback from the server or a local file's contents returned. A parse error is
not it.

**Top moves (highest signal first):**
1. Find XML sinks: `Content-Type: application/xml`, SOAP, SVG/DOCX/XLSX uploads,
   SAML, RSS, sitemap, any endpoint accepting XML (try switching a JSON endpoint to XML).
2. OOB first (blind): define an external entity pointing at your collaborator;
   watch for a hit FROM the server (out-of-band is the safe, reliable confirm).
3. File read: `<!ENTITY x SYSTEM "file:///etc/passwd">` reflected into the response;
   if blind, use an OOB parameter-entity to exfil via DTD.
4. SSRF via XXE: point the entity at internal/metadata endpoints.
5. Billion-laughs is DoS — do NOT run it (out of scope / destructive).

**Confirm, don't theorize:** an OOB interaction from the target or a returned file's
contents (logged), minimal. No callback / no reflected content = hypothesis. Never
run the DoS variant.

**Depth on demand:** `rag_search(source="arsenal", impact="xxe")`.
