# CARD: springboot (framework-specific)

**Oracle:** a Spring Boot-specific weakness yields data, RCE, or bypass — proven by
the concrete effect. Depth in the skill; pull it.

**Top moves (highest signal first):**
1. Exposed Actuator: `/actuator`, `/actuator/env`, `/heapdump`, `/mappings`,
   `/configprops`, `/loggers` — env/heapdump leak secrets; `/env` POST + restart can
   escalate to RCE on older versions.
2. Spring4Shell (CVE-2022-22965) + SpEL injection → RCE when the version/binding matches.
3. `/gateway/routes` actuator (Spring Cloud Gateway CVE-2022-22947) → SpEL RCE.
4. H2 console, Eureka, exposed `/jolokia` (→ JNDI/MBean RCE).
5. Error pages leaking stack/version; whitelabel error with SpEL reflection.

**Confirm, don't theorize:** the concrete effect (heapdump secret, SpEL OOB/RCE
callback, actuator env), minimal + non-destructive. STOP at proof.

**Depth on demand (REQUIRED):** `rag_search(source="arsenal", impact="springboot")` —
the skill carries the actuator checklist, version→CVE map, and SpEL payloads.
