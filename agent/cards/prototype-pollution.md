# CARD: prototype-pollution

**Oracle:** you inject `__proto__`/`constructor.prototype` keys that pollute
Object.prototype server- or client-side, changing app behavior — proven by a
gadget effect (a property you set appearing where you never set it, or a chained
XSS/RCE/authz-bypass). A silent accept is not proof without a gadget.

**Top moves (highest signal first):**
1. JSON bodies / query parsing: `{"__proto__":{"polluted":"yes"}}`,
   `?__proto__[polluted]=yes`, `constructor[prototype][polluted]=yes` into any
   endpoint that merges/clones user objects (config merge, query parsers, ORM).
2. Find the gadget: a later code path reading an unset property now returns your
   polluted value — e.g. inject `__proto__[isAdmin]=true`, or a template/option that
   becomes attacker-controlled → XSS (client) or RCE (Node, via child_process opts).
3. Client-side: pollute via URL/hash into a vulnerable sink (many libs) → DOM XSS.

**Confirm, don't theorize:** a demonstrable gadget effect (polluted value changing
an authz decision, firing XSS, or altering a command), logged. A bare accepted
`__proto__` with no observable effect = hypothesis.

**Depth on demand:** `rag_search(source="arsenal", impact="prototype-pollution")`.
