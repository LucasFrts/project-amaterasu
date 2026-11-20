"""Real interactsh-backed out-of-band collaborator for the battery executor.

An `OOBCollaborator` (see `oracle.OOBCollaborator`) is the only thing that lets a
blind/out-of-band oracle arm (`ssrf/url-param`, `command-injection/oob-dns`,
`xxe/oob-exfil`) promote from a WEAK lead to STRONG evidence: it mints an
unguessable per-lead token + a callback host, the executor injects both into the
payload, and `oracle._oob` confirms STRONG *only* when the exact minted token is
observed OUT OF BAND at the collaborator -- never from the in-band response body,
so a server that merely reflects the payload can never mint a hit (FP=0 by
construction).

`InteractshCollaborator` wraps a low-level interactsh client (`_InteractshClient`,
the real projectdiscovery-interactsh register/poll + RSA-OAEP/AES-CFB decrypt
protocol, with its transport injected so it is offline-testable).

`build_collaborator` is the FAIL-CLOSED factory the orchestrator calls: it hands
back a plain `NullCollaborator` (every OOB arm stays weak, never EVIDENCE)
whenever egress is unsafe, no interactsh server is configured, registration
fails, or anything else goes wrong. It NEVER raises and never blocks the run.

Design note (CLAUDE.md "Design Philosophy" / "Safety"): the token mint, the
substring match, and the fail-closed factory are deterministic code -- no LLM
judgment anywhere. Egress is the hard gate here because an OOB callback travels
the network; the in-scope-only guarantee on the ATTACK request itself is still
owned by the executor's own `scope_filter` at the send seam (a callback host
embedded as an in-scope target's param VALUE, never as a destination of its own).
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import time
import urllib.request

from .oracle import NullCollaborator

# A per-lead token: a single DNS label, lowercase-alnum, led by a letter so it is
# always a valid hostname label, 25 chars of 96-bit entropy -- unguessable.
_TOKEN_LEN_HEX = 12  # -> "u" + 24 hex chars

# interactsh callback latency: a blind SSRF/XXE/RCE callback can lag the send by
# a second or two. `polled` re-polls a bounded number of times (sleep injected,
# so tests never wait) before giving up and capping the arm at weak.
POLL_ATTEMPTS = 4
POLL_INTERVAL_S = 1.5

_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


def _rand_label(n: int) -> str:
    """A lowercase-alnum DNS label of length `n`, led by a letter."""
    first = secrets.choice("abcdefghijklmnopqrstuvwxyz")
    return first + "".join(secrets.choice(_ALPHABET) for _ in range(max(0, n - 1)))


class InteractshCollaborator:
    """An `OOBCollaborator` backed by a live interactsh session.

    `new_token` mints a fresh unguessable per-lead token (registered so only
    minted tokens can ever confirm) and returns it with the session callback
    host. `polled(token)` confirms True iff that EXACT minted token is observed
    in an out-of-band interaction (host or raw request), re-polling a bounded
    number of times for callback latency. Fail-closed throughout: a client that
    raises, an unknown token, or an empty token all return False, never raise.
    """

    def __init__(self, client, *, sleep_fn=time.sleep,
                 poll_attempts: int = POLL_ATTEMPTS,
                 poll_interval: float = POLL_INTERVAL_S):
        self._client = client
        self.host = getattr(client, "domain", "") or ""
        self._minted: set[str] = set()
        self._seen: list[str] = []
        self._sleep_fn = sleep_fn
        self._poll_attempts = max(1, int(poll_attempts))
        self._poll_interval = float(poll_interval)

    def new_token(self) -> tuple[str, str]:
        if not self.host:
            return ("", "")
        token = "u" + secrets.token_hex(_TOKEN_LEN_HEX)
        self._minted.add(token)
        return token, self.host

    def polled(self, token: str) -> bool:
        # Only a token WE minted can ever confirm (defense in depth over the
        # oracle's own marker check) -- an empty/unknown token is never a hit.
        if not token or token not in self._minted:
            return False
        if self._observed(token):
            return True
        for i in range(self._poll_attempts):
            self._refresh()
            if self._observed(token):
                return True
            if i + 1 < self._poll_attempts:
                try:
                    self._sleep_fn(self._poll_interval)
                except Exception:
                    pass
        return self._observed(token)

    def _observed(self, token: str) -> bool:
        return any(token in s for s in self._seen)

    def _refresh(self) -> None:
        try:
            new = self._client.poll()
        except Exception:
            return
        if new:
            self._seen.extend(str(s) for s in new)


def _default_http_fn(proxy: str | None = None):
    """Real HTTP transport for `_InteractshClient`, routed through `proxy` when
    given (the egress proxy -- never the operator's bare IP). Returns
    `(status, body_bytes)`; a network error surfaces as a raised exception the
    caller (register) turns into a fail-closed NullCollaborator."""
    handler = urllib.request.ProxyHandler(
        {"http": proxy, "https": proxy} if proxy else {})
    opener = urllib.request.build_opener(handler)

    def _http(method: str, url: str, headers: dict | None = None,
              body: bytes | None = None):
        req = urllib.request.Request(url, data=body, method=method,
                                     headers=headers or {})
        try:
            with opener.open(req, timeout=10) as resp:
                return resp.getcode(), resp.read()
        except urllib.error.HTTPError as e:  # a 4xx/5xx still carries a body
            return e.code, e.read() if hasattr(e, "read") else b""

    return _http


class _InteractshClient:
    """Minimal projectdiscovery-interactsh client: RSA-2048 register, poll, and
    RSA-OAEP(SHA256)-unwrap + AES-CFB-decrypt of each interaction. The HTTP
    transport is injected (`http_fn`) so the whole protocol is offline-testable;
    `_default_http_fn` provides the real, proxy-routed transport in production.

    Registration failure RAISES -- `build_collaborator` catches it and falls
    back to a NullCollaborator (fail-closed)."""

    def __init__(self, *, server: str, proxy: str | None = None,
                 http_fn=None, auth_token: str | None = None):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        self._server = (server or "").strip().strip("/")
        if not self._server:
            raise RuntimeError("interactsh: no server configured")
        self._http = http_fn or _default_http_fn(proxy)
        self._auth = (auth_token or os.environ.get("AMATERASU_INTERACTSH_TOKEN")
                      or os.environ.get("INTERACTSH_TOKEN") or "")
        self._priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_pem = self._priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        self._pub_b64 = base64.b64encode(pub_pem).decode()
        self._corr = _rand_label(20)
        self._secret = secrets.token_hex(16)
        self.domain = f"{self._corr}{_rand_label(13)}.{self._server}"
        self._register()

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self._auth:
            h["Authorization"] = self._auth
        return h

    def _register(self) -> None:
        body = json.dumps({"public-key": self._pub_b64,
                           "secret-key": self._secret,
                           "correlation-id": self._corr}).encode()
        status, _ = self._http("POST", f"https://{self._server}/register",
                               self._headers(), body)
        if status != 200:
            raise RuntimeError(f"interactsh register failed: {status}")

    def poll(self) -> list[str]:
        """Observed interactions since registration, each flattened to a single
        string (full-id host + unique-id + raw request) for substring matching.
        Empty (never raising) on no data or any decrypt/parse error."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers import (Cipher, algorithms,
                                                            modes)

        url = f"https://{self._server}/poll?id={self._corr}&secret={self._secret}"
        try:
            status, raw = self._http("GET", url, self._headers(), None)
        except Exception:
            return []
        if status != 200 or not raw:
            return []
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            return []
        items = data.get("data") or []
        aes_key_b64 = data.get("aes_key") or ""
        if not items or not aes_key_b64:
            return []
        try:
            aes_key = self._priv.decrypt(
                base64.b64decode(aes_key_b64),
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                             algorithm=hashes.SHA256(), label=None))
        except Exception:
            return []
        out: list[str] = []
        for it in items:
            try:
                blob = base64.b64decode(it)
                iv, ct = blob[:16], blob[16:]
                dec = Cipher(algorithms.AES(aes_key), modes.CFB(iv)).decryptor()
                plain = dec.update(ct) + dec.finalize()
                obj = json.loads(plain)
                out.append(" ".join(
                    str(obj.get(k, "")) for k in
                    ("full-id", "unique-id", "raw-request", "remote-address")))
            except Exception:
                continue
        return out


def _default_client_factory(http_fn=None, proxy_override=None):
    def _factory(*, server: str, proxy: str | None = None):
        return _InteractshClient(server=server,
                                 proxy=proxy_override or proxy,
                                 http_fn=http_fn)
    return _factory


def build_collaborator(*, egress_safe: bool, server: str | None = None,
                       proxy: str | None = None, http_fn=None,
                       client=None, client_factory=None):
    """FAIL-CLOSED factory for the battery's OOB collaborator.

    Returns a live `InteractshCollaborator` only when egress is safe AND a
    working interactsh session can be established; a plain `NullCollaborator`
    (every OOB arm stays weak, never EVIDENCE) in EVERY other case -- egress
    off/unsafe, no server configured, registration failure, or any exception.
    Never raises, never blocks the run.

    `client` injects a ready low-level client (tests/ops); `client_factory`
    injects a `(*, server, proxy) -> client` builder; otherwise the real
    `_InteractshClient` is built against `server` (or the
    `AMATERASU_INTERACTSH_SERVER` / `INTERACTSH_SERVER` env var).
    """
    if not egress_safe:
        return NullCollaborator()
    try:
        if client is None:
            server = (server or os.environ.get("AMATERASU_INTERACTSH_SERVER")
                      or os.environ.get("INTERACTSH_SERVER"))
            if not server:
                return NullCollaborator()
            factory = client_factory or _default_client_factory(http_fn)
            client = factory(server=server, proxy=proxy)
        if client is None or not getattr(client, "domain", ""):
            return NullCollaborator()
        return InteractshCollaborator(client)
    except Exception:
        return NullCollaborator()
