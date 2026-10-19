# CARD: laravel (framework-specific)

**Oracle:** a Laravel-specific weakness gives you code exec, data, or auth bypass —
proven by the concrete effect. Framework depth lives in the skill; pull it.

**Top moves (highest signal first):**
1. `APP_KEY` leak (exposed `.env`, debug page) → forge/decrypt cookies & signed
   URLs → often RCE via the decrypt→unserialize path (CVE-2018-15133 style).
2. Debug mode on (`APP_DEBUG=true`) → Ignition/Whoops stack traces leak env +
   known Ignition RCE (CVE-2021-3129) if the version matches.
3. Route/mass-assignment: unguarded `$fillable`/`$guarded` → set privileged fields.
4. Exposed `/telescope`, `/horizon`, `/_ignition`, `/.env`, `/storage` listings.
5. Deserialization via the decrypt path when APP_KEY is known.

**Confirm, don't theorize:** the concrete effect (decrypted cookie, Ignition RCE
callback, privileged field set), minimal + non-destructive. STOP at proof.

**Depth on demand (REQUIRED for this class):**
`rag_search(source="arsenal", impact="laravel")` — the framework skill carries the
version→CVE map, exact payloads, and the APP_KEY exploitation chain.
