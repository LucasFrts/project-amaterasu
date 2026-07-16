---
tool: jwt_tool
vuln_classes: [auth-bypass, ato]
mcp: mcp__arsenal__arsenal_jwt_tool
tier: 2
profiles: [normal, stealth]
---
## WHEN
You have CAPTURED a real JWT the app accepts (Authorization: Bearer, a cookie, or a body field) AND that token is the trust boundary for a privileged action. Use it to forge a variant that impersonates another user / elevates a claim. Not for tokens the server ignores in favor of a session cookie, and not a discovery tool — capture the token first.

## INVOKE
`mcp__arsenal__arsenal_jwt_tool(target="<the JWT string>", args=[...])` — `target` is the TOKEN itself (ticarpi `jwt_tool <token>`), NOT a URL. Non-aggressive, no `justification`. Bare `target` decodes header/payload and lists claims. Forge modes: `-X a` (alg:none — strip the signature, `"alg":"none"`); `-X k -pk pubkey.pem` (RS256→HS256 key confusion — re-sign HS256 using the server's PUBLIC key bytes as the HMAC secret); `-C -d wordlist.txt` (crack a weak HMAC secret offline). `-I -pc <claim> -pv <value>` tampers one claim before re-signing (e.g. `-pc sub -pv victimB`, `-pc role -pv admin`); `-V -pk pubkey.pem` verifies a candidate public key matches. jwt_tool in token mode forges/analyzes LOCALLY and sends NO traffic — replay the forged token to a privileged endpoint through burp/replay (keeps the egress + scope gate). Do NOT pass `-t <url>` (fires the tool straight at the app, bypassing egress/scope) or the interactive `-T` tamper mode.

## READ
Bare decode prints `Token header values:` / `Token payload values:` — read `alg`, `kid`, `jku`/`jwk`, and the identity/authorization claims (`sub`, `role`, `is_admin`, `tenant_id`, `exp`). `-X a` emits the forged `alg:none` tokens (three case variants: `none`/`None`/`NONE`) — a working one is a token with an empty signature segment. `-X k` prints `jwt_tool_<hash>` — the RS256→HS256 forgery signed with the public key. `-C` prints either `[+] <secret> is the CORRECT key!` (crack hit — you now own the signing key) or `the provided dictionary has no valid key` (miss; the secret is strong — stop, don't report). `-V` prints `Signature is VALID` / `INVALID` for the public-key check. jwt_tool only PRODUCES the token — the decode/forge is a lab result, never impact on its own.

## CONFIRM
Confirmed = a token YOU forged (alg:none, key-confusion HS256, or one signed with a cracked/leaked secret) is REPLAYED to a privileged, in-scope endpoint and the server acts under the forged identity — e.g. `GET /api/users/<victimB>` or `/api/admin` returns victim B's data / an admin-only action succeeds that your original token could not do. State whose identity you assumed and the exact authorized action.

**NOT confirmation (downgrade to hypothesis):**
- A decoded or re-signed token that you never sent, or that still returns `401`/`403` when replayed — forging is not impact; only an accepted forged token is (account-takeover Path 6).
- The server ignores your tampered `sub`/`role` and keys off the session cookie — then the JWT is NOT the trust boundary, no finding (auth-bypass discipline: read the actual state, don't infer from the reflected claim).
- `-C` reporting no key found — a strong secret is not crackable; that is a negative, not a weak-secret finding.
- alg:none "works" only against a JWT library configured for `none` in a lab you control, but the real server rejects it — a rejected forgery proves nothing.
- Any success that depended on the tool SENDING traffic itself (`-t <url>`) — that path bypasses egress/scope; re-prove it through the proxy before reporting.

## PITFALLS
- `target` must be the token STRING; a URL there just decodes garbage (tools.yaml `avoid_when`: pass the token, not a URL).
- Key confusion (`-X k`) needs the server's real RSA public key as PEM — pull it from the JWKS (`/.well-known/jwks.json`) or a TLS cert and convert JWK→PEM first; the wrong key produces a signature the server won't accept.
- Cracking a strong random HMAC secret is futile — cap the dictionary to common/leaked secrets; a long run that finds nothing is expected, not a bug.
- A forged token that fails may be rejected on `exp`/`nbf`/`aud`/`iss` before signature checking — decode and match those claims to a live token before blaming the signature path.
- Never confirm from jwt_tool output alone; the accept/reject decision lives on the server — replay through burp/replay and read the real response.
- Don't drive the tool at the live app (`-t`) — that leaks past the egress gate and the scope audit.

## SOURCES
- KB: `knowledge-base/bugbountydaily/posts/166-the-ultimate-guide-to-jwt-vulnerabilities-and-attacks-with-e.md` (alg confusion, weak secrets, kid injection taxonomy), `54-one-token-to-rule-them-all-obtaining-global-admin-in-every-e.md` (forged/undocumented token → cross-tenant identity assumption = the impact bar), `383-from-zero-to-hero-part-1-bypassing-intel-dcm-s-authenticatio.md` (auth bypass by feeding the server a token it trusts).
- Refs: `skills/account-takeover/SKILL.md` (Path 6 JWT: alg:none / RS256→HS256 public-key confusion / weak-HMAC `hashcat -m 16500` / kid injection, and the "forged token must reach a privileged endpoint as victim B — decoding is not impact" gate), `skills/auth-bypass/SKILL.md` (JWT alg-confusion HS256/RS256 grounding — Jitsi, Linktree/Newspack signature-skip), `../recon-skills/redteam/hunt-api-misconfig/SKILL.md` (JWT alg=none / RS256→HS256 / kid path-traversal / embedded-JWK payloads).
- Contract: `agent/mcp/arsenal_mcp_server.py` (`jwt_tool` EXPOSED entry — non-aggressive, `_run` fail-closed on `AMATERASU_SCOPE_FILE`), `arsenal/tools.yaml` (`jwt_tool` `invoke: "jwt_tool {target}"`, `avoid_when: pass the actual token string, not a URL`).
