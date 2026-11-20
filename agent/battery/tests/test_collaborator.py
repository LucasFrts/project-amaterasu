"""The real interactsh-backed OOB collaborator + its fail-closed factory.

No real network: every test injects either a fake low-level client or a fake
`http_fn` transport. The crypto round-trip test simulates the interactsh server
by encrypting a crafted interaction with the client's OWN registered public key,
so the real register/poll/RSA-OAEP/AES-CFB decryption path is exercised offline.
"""
import base64
import json
import os

import pytest

from amaterasu.agent.battery import collaborator as C
from amaterasu.agent.battery.oracle import NullCollaborator


class _FakeClient:
    """A low-level interactsh client stand-in: a fixed registered domain and a
    scripted list of observed interaction strings."""

    def __init__(self, domain="abc123xyz789.oast.example", observed=None):
        self.domain = domain
        self._observed = list(observed or [])
        self.polls = 0

    def observe(self, s):
        self._observed.append(s)

    def poll(self):
        self.polls += 1
        return list(self._observed)


# --- InteractshCollaborator -------------------------------------------------


def test_new_token_is_unguessable_dns_safe_and_registered():
    c = C.InteractshCollaborator(_FakeClient())
    tok, host = c.new_token()
    assert host == "abc123xyz789.oast.example"
    assert tok and tok.isalnum() and tok.islower()
    assert 12 <= len(tok) <= 63           # a single valid DNS label
    t2, _ = c.new_token()
    assert t2 != tok                       # fresh per lead


def test_polled_true_only_for_minted_token_seen_out_of_band():
    client = _FakeClient()
    c = C.InteractshCollaborator(client, sleep_fn=lambda _s: None)
    tok, host = c.new_token()
    # not observed yet
    assert c.polled(tok) is False
    # server observes a DNS/HTTP hit carrying the token as the leftmost label
    client.observe(f"{tok}.{host}")
    assert c.polled(tok) is True


def test_polled_rejects_token_never_minted():
    """FP-safety: even if the collaborator observes a string, a token it never
    minted is never confirmed."""
    client = _FakeClient(observed=["deadbeefdeadbeef.abc123xyz789.oast.example"])
    c = C.InteractshCollaborator(client, sleep_fn=lambda _s: None)
    assert c.polled("deadbeefdeadbeef") is False       # never minted here


def test_polled_substring_match_in_raw_request():
    client = _FakeClient()
    c = C.InteractshCollaborator(client, sleep_fn=lambda _s: None)
    tok, host = c.new_token()
    client.observe(f"GET /{tok}.dtd HTTP/1.1\r\nHost: {host}\r\n")
    assert c.polled(tok) is True


def test_polled_never_raises_on_client_error():
    class _Boom:
        domain = "x.oast.example"
        def poll(self):
            raise RuntimeError("network down")
    c = C.InteractshCollaborator(_Boom(), sleep_fn=lambda _s: None)
    tok, _ = c.new_token()
    assert c.polled(tok) is False          # fail-closed, no crash


def test_empty_token_never_polls():
    c = C.InteractshCollaborator(_FakeClient(), sleep_fn=lambda _s: None)
    assert c.polled("") is False
    assert c.polled(None) is False


# --- build_collaborator (fail-closed factory) -------------------------------


def test_build_fail_closed_when_egress_unsafe():
    got = C.build_collaborator(egress_safe=False, client=_FakeClient())
    assert isinstance(got, NullCollaborator)


def test_build_uses_injected_client_when_egress_safe():
    got = C.build_collaborator(egress_safe=True, client=_FakeClient())
    assert isinstance(got, C.InteractshCollaborator)
    tok, host = got.new_token()
    assert host == "abc123xyz789.oast.example"


def test_build_fail_closed_when_no_server_configured(monkeypatch):
    monkeypatch.delenv("AMATERASU_INTERACTSH_SERVER", raising=False)
    monkeypatch.delenv("INTERACTSH_SERVER", raising=False)
    got = C.build_collaborator(egress_safe=True)       # no client, no server
    assert isinstance(got, NullCollaborator)


def test_build_fail_closed_when_registration_raises(monkeypatch):
    def _boom(**_kw):
        raise RuntimeError("register failed")
    got = C.build_collaborator(egress_safe=True, server="oast.example",
                               client_factory=_boom)
    assert isinstance(got, NullCollaborator)


# --- real _InteractshClient crypto round-trip (offline, fake transport) -----


def _simulated_interactsh_transport():
    """A fake `http_fn` that plays the interactsh server: it captures the
    registered RSA public key and, on /poll, returns one AES-encrypted
    interaction (RSA-OAEP-wrapped AES key) that only the client's private key
    can open -- exactly the real wire shape."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    state = {"pubkey": None, "token": None, "domain": None}

    def http_fn(method, url, headers=None, body=None):
        if url.endswith("/register"):
            payload = json.loads(body)
            pem = base64.b64decode(payload["public-key"])
            state["pubkey"] = serialization.load_pem_public_key(pem)
            state["domain"] = payload.get("correlation-id", "")
            return 200, b'{"message":"registration successful"}'
        if "/poll" in url:
            if not (state["pubkey"] and state["token"]):
                return 200, b'{"data":[],"aes_key":""}'
            interaction = json.dumps({
                "protocol": "dns",
                "full-id": f"{state['token']}.{state['domain']}xyz.oast.example",
                "raw-request": f"nslookup {state['token']}.oast.example",
            }).encode()
            aes_key = os.urandom(16)
            iv = os.urandom(16)
            enc = Cipher(algorithms.AES(aes_key), modes.CFB(iv)).encryptor()
            ct = iv + enc.update(interaction) + enc.finalize()
            wrapped = state["pubkey"].encrypt(
                aes_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                      algorithm=hashes.SHA256(), label=None))
            resp = {"data": [base64.b64encode(ct).decode()],
                    "aes_key": base64.b64encode(wrapped).decode()}
            return 200, json.dumps(resp).encode()
        return 404, b""

    return http_fn, state


def test_real_client_register_and_decrypt_poll_roundtrip():
    http_fn, state = _simulated_interactsh_transport()
    client = C._InteractshClient(server="oast.example", http_fn=http_fn)
    assert client.domain and client.domain.endswith(".oast.example")
    # server will mint an interaction carrying this token
    state["token"] = "feedfacefeedface"
    observed = client.poll()
    assert any("feedfacefeedface" in o for o in observed)


def test_real_client_poll_empty_is_safe():
    http_fn, _state = _simulated_interactsh_transport()
    client = C._InteractshClient(server="oast.example", http_fn=http_fn)
    assert client.poll() == []             # no interactions yet -> empty, no raise


def test_build_real_collaborator_end_to_end_offline():
    """build_collaborator with a real client_factory wired to the simulated
    transport yields a live InteractshCollaborator that confirms the token."""
    http_fn, state = _simulated_interactsh_transport()

    def factory(*, server, proxy=None):
        return C._InteractshClient(server=server, http_fn=http_fn)

    c = C.build_collaborator(egress_safe=True, server="oast.example",
                             client_factory=factory)
    assert isinstance(c, C.InteractshCollaborator)
    tok, host = c.new_token()
    state["token"] = tok
    # override sleep so no wall-clock wait in the test
    c._sleep_fn = lambda _s: None
    assert c.polled(tok) is True


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q"])
