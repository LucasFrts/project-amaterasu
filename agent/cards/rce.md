# CARD: rce (remote code execution)

**Oracle:** you execute attacker-controlled code/commands on the server — proven by
an OOB callback from the server, a controlled time delay, or command output
reflected back. The HIGHEST-impact class — chase a confirmed one hard, but prove it.

**Top moves (highest signal first):**
1. Command injection: shell metacharacters (`;`, `|`, `` ` ``, `$(…)`, newline) in
   any param that feeds a system call / filename / archive / image / ping / DNS
   lookup; confirm with an OOB DNS/HTTP callback or `sleep`.
2. Known-CVE path: match the fingerprint to a context-CVE with a public PoC
   (cve-analyst already did this — drive the exact PoC, don't improvise).
3. Template/expression → RCE escalation (see ssti), deserialization → RCE (see
   deserialization), file-upload → webshell, SSRF→internal-RCE chain.
4. Blind only: establish OOB first, then expand to output/read just enough to prove.

**Confirm, don't theorize:** an OOB hit originating from the target, a repeatable
delay, or returned command output — logged, minimal, NON-destructive (id/hostname/
DNS ping, never rm/write). STOP at proof. metasploit/sqlmap-os need --confirm.

**Depth on demand:** `rag_search(source="arsenal", impact="rce")`.
