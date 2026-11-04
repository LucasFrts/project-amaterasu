# subsystem health

no dead subsystems — every enabled subsystem with input produced output.

| subsystem | status | events | note |
|---|---|---|---|
| fingerprint | FIRED | 1 | per-host tech/js/product extraction — the input of everything below |
| cve_match | FIRED | 1 | deterministic fingerprint->CVE candidate matching |
| msf_match | FIRED | 1 | Group C: CVE -> metasploit module safe/unsafe classification |
| cve_analyst | FIRED | 1 | Group B: tool-enabled CVE confirmation (cve MCP + RAG fallback) |
| policy_gate | FIRED | 1 | ROE-derived tool/category deny gate |
| recon_dispatch | FIRED | 1 | Group A: screenshots, service scans, dorking |
| recon_strategist | FIRED | 1 | LLM recon theory (opt-in via --recon-strategist) |
| param_discovery | FIRED | 1 | Fix B: arjun on param-less endpoints -> re-matrixed injection leads |
| scanner_drive | SKIPPED | 0 | Fix A: deterministic dalfox/xsstrike drive on a reflective reached-surface lead — the run never reached it |
| triage | FIRED | 1 | batched analyst -> suspected vuln classes |
| js_api_miner | FIRED | 1 | sourcemap/JS-bundle API mining -> hunt surface |
| endpoint_matrix | FIRED | 2 | shared endpoint -> vuln-class classifier feeding every surface producer |
| crawl | FIRED | 2 | deep/anon browser crawl + JS-mined seed surface |
| memory_recall | FIRED | 1 | two-tier memory stores backing strategist/hunter recall |
| strategist | FIRED | 85 | theory-of-target reasoning loop briefing the hunter |
| provider_hybrid | SKIPPED | 0 | local(Ollama) vs DeepSeek routing — silence hides a total local outage — disabled for this run |
| hunt | FIRED | 64 | hunt laps producing a verdict per lead |
| auth_hunt | FIRED | 1 | authenticated replay/authz sweep |
| impact_validation | FIRED | 29 | deterministic own/cross/unauth authz replay injected into the 7-Q gate |
| payload_forge | FIRED | 10 | forged test scenarios injected into the hunt body |
| off_lead | FIRED | 11 | hunter answered a different class than its lead asked for — a counter, so silence is the GOOD outcome and never an alarm |
| finding_gate | FIRED | 42 | canonicalization + duplicate suppression of confirmed findings |
| capabilities | NOT_WIRED | 0 | capability registry MCP — deliberately absent from provider DEFAULT_ALLOWED; unreachable from the hunt loop by design |
