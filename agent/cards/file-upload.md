# CARD: file-upload

**Oracle:** you upload a file that the server stores and then EXECUTES or serves in
a dangerous way — proven by reaching your uploaded payload (webshell runs, stored
XSS fires, path traversal writes outside the dir). A rejected or inert upload is not it.

**Top moves (highest signal first):**
1. Bypass type checks: double extension (`.php.jpg`), null byte, case
   (`.pHp`/`.phtml`/`.php5`), content-type spoof, magic-byte prefix + script body,
   trailing dot/space, `.htaccess`/`web.config` to re-map handlers.
2. Find where it lands: predictable/returned URL → fetch it; if it executes
   server-side (php/jsp/aspx) → RCE; if served with your HTML/SVG → stored XSS.
3. Path traversal in filename (`../../`) to overwrite/escape the upload dir.
4. Image parsers: SVG with script (XSS/SSRF), polyglot, ImageTragick-class CVEs,
   ZIP slip for archive uploads.

**Confirm, don't theorize:** reach your uploaded payload and show the effect
(webshell `id`, XSS alert-marker, file written) — minimal, non-destructive, then
STOP. An accepted upload you can't reach/execute = hypothesis.

**Depth on demand:** `rag_search(source="arsenal", impact="file-upload")`.
