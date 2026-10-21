"""Raw-CDP session driver for Lightpanda Cloud (the default browser backend —
see browser_backend.LightpandaBackend / get_browser_backend()).

Lightpanda speaks plain CDP over one websocket per account/token (no local
process, no debug-port HTTP listing like a local Chrome). This mirrors the
existing local-CDP style in browser.py's `_CDPPage` (same websocket-client
dependency, same roundtrip-by-id pattern) but attaches to a page TARGET on the
remote browser via `Target.attachToTarget(flatten=True)` instead of resolving
a local /json page list, and keeps every command tagged with the resulting
`sessionId` as CDP's flat-session mode requires.

Known limitation (documented, not worked around here): Lightpanda Cloud force-
closes a CDP connection after 15 minutes regardless of remaining quota — a
caller driving a job longer than that must reconnect; nothing here reconnects
automatically, since every real caller today (LightpandaBackend driving one
`amaterasu-explore` step, or a probe) is well under that ceiling."""
from __future__ import annotations

import json as _json
import time


class LightpandaSession:
    """One attached page session against a Lightpanda Cloud browser endpoint."""

    def __init__(self, ws_url: str):
        self._ws_url = ws_url
        self._ws = None
        self._id = 0
        self._session_id = None
        self._target_id = None
        self._req_index: dict = {}
        self._opened_at = None

    # ── transport ──────────────────────────────────────────────────────────
    def connect(self) -> None:
        from websocket import create_connection
        self._ws = create_connection(self._ws_url, timeout=20, suppress_origin=True)
        self._opened_at = time.monotonic()
        created = self._browser_cmd("Target.createTarget", {"url": "about:blank"})
        self._target_id = created["result"]["targetId"]
        attached = self._browser_cmd(
            "Target.attachToTarget", {"targetId": self._target_id, "flatten": True})
        self._session_id = attached["result"]["sessionId"]
        self._cmd("Page.enable", {})
        self._cmd("Network.enable", {})
        self._cmd("Runtime.enable", {})

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _browser_cmd(self, method: str, params: dict) -> dict:
        return self._roundtrip({"id": self._next_id(), "method": method, "params": params or {}})

    def _cmd(self, method: str, params: dict) -> dict:
        msg = {"id": self._next_id(), "method": method, "params": params or {}}
        if self._session_id:
            msg["sessionId"] = self._session_id
        return self._roundtrip(msg)

    def _roundtrip(self, msg: dict) -> dict:
        mid = msg["id"]
        self._ws.send(_json.dumps(msg))
        while True:
            m = _json.loads(self._ws.recv())
            if m.get("id") == mid:
                return m
            self._index_event(m)

    def _drain(self, timeout: float = 0.2) -> None:
        """Non-blocking best-effort read of queued CDP events (Network.* mostly)
        so observe_network() reflects traffic from the navigation that just
        happened, without a dedicated listener thread."""
        old = self._ws.gettimeout()
        self._ws.settimeout(timeout)
        try:
            while True:
                m = _json.loads(self._ws.recv())
                self._index_event(m)
        except Exception:
            pass
        finally:
            self._ws.settimeout(old)

    def _index_event(self, m: dict) -> None:
        method = m.get("method") or ""
        params = m.get("params") or {}
        if method == "Network.requestWillBeSent":
            reqid = params.get("requestId")
            req = params.get("request") or {}
            self._req_index[reqid] = {
                "reqid": reqid, "method": req.get("method"), "url": req.get("url"),
                "status": None, "headers": req.get("headers") or {},
            }
        elif method == "Network.responseReceived":
            entry = self._req_index.get(params.get("requestId"))
            if entry is not None:
                entry["status"] = (params.get("response") or {}).get("status")

    # ── driving ────────────────────────────────────────────────────────────
    def navigate(self, url: str, *, settle: float = 1.5) -> None:
        self._cmd("Page.navigate", {"url": url})
        time.sleep(settle)
        self._drain()

    def evaluate(self, expression: str):
        r = self._cmd("Runtime.evaluate",
                       {"expression": expression, "awaitPromise": True, "returnByValue": True})
        res = (r or {}).get("result", {})
        if res.get("exceptionDetails"):
            return None
        return res.get("result", {}).get("value")

    def click(self, selector: str) -> None:
        self.evaluate(
            "(function(){var e=document.querySelector(%s); if(e) e.click();})()" % _json.dumps(selector))

    def fill(self, selector: str, value: str) -> None:
        # Narrow text-input setter, NOT a general evaluate: one fixed script with the
        # selector and value JSON-encoded in. Uses the native value setter so framework
        # (React-style) controlled inputs see the change, then fires input/change.
        self.evaluate(
            "(function(){var e=document.querySelector(%s); if(!e) return; "
            "var d=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e),'value'); "
            "if(d&&d.set){d.set.call(e,%s);}else{e.value=%s;} "
            "e.dispatchEvent(new Event('input',{bubbles:true})); "
            "e.dispatchEvent(new Event('change',{bubbles:true}));})()"
            % (_json.dumps(selector), _json.dumps(value), _json.dumps(value)))

    def current_url(self) -> str:
        return self.evaluate("location.href") or ""

    def dom_text(self) -> str:
        return self.evaluate(
            "document.title + '\\n' + "
            "(document.body ? document.body.innerText.slice(0,4000) : '')") or ""

    def observe_network(self) -> list[dict]:
        self._drain()
        return [dict(v) for v in self._req_index.values()]

    def get_request(self, reqid) -> dict:
        entry = self._req_index.get(reqid) or {}
        return {"url": entry.get("url", ""), "headers": entry.get("headers", {})}

    def set_cookies(self, cookies: dict, domain: str) -> int:
        cookie_list = [{"name": k, "value": v, "domain": domain, "path": "/"}
                       for k, v in (cookies or {}).items() if k and v]
        if not cookie_list:
            return 0
        self._cmd("Network.setCookies", {"cookies": cookie_list})
        return len(cookie_list)

    # ── lifecycle ──────────────────────────────────────────────────────────
    def elapsed(self) -> float:
        return time.monotonic() - self._opened_at if self._opened_at else 0.0

    def close(self) -> None:
        try:
            if self._target_id:
                self._browser_cmd("Target.closeTarget", {"targetId": self._target_id})
        except Exception:
            pass
        try:
            if self._ws is not None:
                self._ws.close()
        except Exception:
            pass
