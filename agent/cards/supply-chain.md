# CARD: supply-chain

**Oracle:** you control (or could control) a dependency/asset the target trusts —
proven by a claimable package/subdomain/script source, not just "they use X". Depth
in the skill; pull it.

**Top moves (highest signal first):**
1. Dependency confusion: an internal package name referenced but unclaimed on the
   public registry (npm/PyPI/RubyGems) — registration = code exec in their build.
2. Dangling script/asset: a `<script src>` / CDN / S3 bucket / subdomain the target
   references but no longer owns (overlaps subdomain-takeover) → claim it.
3. Typosquat / abandoned maintainer / expired domain in the dep graph.
4. CI/CD + build-config leaks (tokens in .git, CI yml) enabling a push to their pipeline.
5. Compromised/outdated dep with a known malicious or RCE advisory.

**Confirm, don't theorize:** show the asset is ACTUALLY claimable/controllable (the
registry 404 + your successful claim on a throwaway, or the dangling CNAME), logged.
Do NOT publish a real malicious package — prove claimability, stop. "Uses an old
lib" alone is not a finding.

**Depth on demand (REQUIRED):** `rag_search(source="arsenal", impact="supply-chain")`.
