# CARD: deserialization

**Oracle:** the server deserializes attacker-controlled bytes into objects,
reachable to code execution or logic abuse — proven by an OOB callback or a gadget
effect. A decode error alone is not proof.

**Top moves (highest signal first):**
1. Spot serialized blobs: Java (`rO0AB`/`ac ed 00 05`), PHP (`O:8:`), .NET
   (`AAEAAAD`), Python pickle, Ruby Marshal, in cookies/params/viewstate/caches.
2. Match the stack → a known gadget chain (ysoserial for Java, phpggc for PHP);
   drive the exact OOB payload (DNS/HTTP callback) to confirm reach BEFORE escalating.
3. Look for the sink: `readObject`, `unserialize`, `pickle.loads`, `Marshal.load`,
   insecure `yaml.load`, viewstate without MAC.
4. If signed/MAC'd, check for a leaked/weak key (viewstate `__VIEWSTATEGENERATOR`,
   hardcoded secret) before assuming it's safe.

**Confirm, don't theorize:** an OOB interaction from the server proving your
serialized payload executed, logged, minimal. STOP — do not run a destructive
gadget. No callback = hypothesis.

**Depth on demand:** `rag_search(source="arsenal", impact="deserialization")`.
