# CARD: lfi (local file inclusion / path traversal)

**Oracle:** you read (or include) a server-side file you shouldn't — proven by
returning the contents of a known file (`/etc/passwd`, app source, a config with
secrets). A 404/error is not it.

**Top moves (highest signal first):**
1. Path params (file/path/page/template/download/lang/view): `../../../../etc/passwd`,
   encoded (`%2e%2e%2f`, double `%252e`), absolute path, null byte (legacy).
2. PHP wrappers for source/leak: `php://filter/convert.base64-encode/resource=index.php`,
   `data://`, `expect://`, `zip://`.
3. Traversal → RCE escalation: log poisoning, `/proc/self/environ`, session files,
   or LFI→include of an uploaded file.
4. Download/export endpoints that build a path from input are prime; also template
   `view=` params (can overlap ssti).

**Confirm, don't theorize:** the actual contents of a sensitive file returned
(logged), minimal — read ONE proof file (/etc/passwd or a config), do not exfil
the filesystem. Blind traversal without readable output = hypothesis.

**Depth on demand:** `rag_search(source="arsenal", impact="lfi")`.
