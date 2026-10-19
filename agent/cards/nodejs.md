# CARD: nodejs (framework-specific)

**Oracle:** a Node/Express-specific weakness yields code exec, data, or bypass —
proven by the concrete effect. Depth in the skill; pull it.

**Top moves (highest signal first):**
1. Prototype pollution → gadget (see prototype-pollution): lodash/merge/qs parsing
   `__proto__` → RCE via child_process options or template pollution.
2. `child_process` command injection: user input into exec/spawn args.
3. SSRF/SSTI in common libs; `vm`/`eval` sinks; unsafe `require()` of user path.
4. Dependency CVEs: match package.json/lockfile versions to known RCE/proto-pollution
   advisories (cve-analyst territory).
5. Express misconfig: missing auth middleware order, `req.query`/`req.body` trusted
   in a path, verbose errors leaking stack.

**Confirm, don't theorize:** the concrete effect (OOB from a gadget/injection, leaked
data), minimal + non-destructive. STOP at proof.

**Depth on demand (REQUIRED):** `rag_search(source="arsenal", impact="nodejs")` —
the skill carries the gadget chains, vulnerable-lib list, and exact payloads.
