"""SP3 §4.3 deterministic replay diff: score owner-baseline / cross / unauth
responses into IDOR/BAC verdicts. Pure + offline — no LLM, no network."""
from __future__ import annotations

import json as _json
import re
from urllib.parse import parse_qs, urlparse

from amaterasu.agent.config import BODY_SIM_THRESHOLD, DENY_STATUS, OWNER_TOKEN_MIN_LEN

_TOKEN = re.compile(r"[A-Za-z0-9_]+")


def _canon(s: str) -> str:
    """JSON-canonicalize (sorted keys) so body_similarity ignores key order;
    non-JSON passes through unchanged."""
    try:
        return _json.dumps(_json.loads(s), sort_keys=True)
    except Exception:
        return s or ""


def _tokens(text: str) -> set:
    return set(_TOKEN.findall(text or ""))


def body_similarity(a: str, b: str) -> float:
    """Jaccard token similarity 0..1 over JSON-canonicalized bodies."""
    ta, tb = _tokens(_canon(a)), _tokens(_canon(b))
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _idish(seg: str) -> bool:
    return seg.isdigit() or (len(seg) >= 8 and seg.replace("-", "").isalnum())


def owner_tokens(instance: dict) -> set:
    """Concrete owner-identifying values from the captured request: real id path
    segments (the ones that templated to :id) + query ref VALUES. Used to prove a
    cross/unauth response actually leaked THIS owner's object (not a generic page)."""
    parsed = urlparse(str(instance.get("url", "") or ""))
    toks: set = set()
    for seg in (parsed.path or "").split("/"):
        if seg and _idish(seg):
            toks.add(seg)
    for vals in parse_qs(parsed.query).values():
        for v in vals:
            if v:
                toks.add(v)
    # Short values (a 2-3 digit id, ?ref=42) collide with unrelated numeric fields
    # and are not owner-unique; require a min length. The full different-owner check
    # is the slice-4 own-object comparison. (Content-length delta, a 4th spec signal,
    # is intentionally not used yet — body_similarity is the slice-2 proxy.)
    return {t for t in toks if len(t) >= OWNER_TOKEN_MIN_LEN and t != "<redacted>"}


def _why(conf, replay_as, vuln_class, status, sim, token):
    if conf == "none":
        return f"{replay_as} properly denied (status {status})"
    who = "an unauthenticated request" if replay_as == "unauth" else "the other account"
    tok = "owner-unique token present" if token else "owner token NOT present"
    return (f"{who} got status {status}, body sim {sim:.2f} vs owner baseline, "
            f"{tok} -> {vuln_class} ({conf})")


def _score(instance, baseline_body, resp, toks, *, replay_as, vuln_class,
           own_other_body=None):
    status = int(resp.get("status", 0) or 0)
    body = str(resp.get("body", "") or "")
    sim = body_similarity(baseline_body, body)
    token_present = any(t in body for t in toks)
    ok = 200 <= status < 300 and status not in DENY_STATUS
    differs_from_own = None
    if replay_as == "cross" and own_other_body is not None:
        differs_from_own = body_similarity(body, own_other_body) < BODY_SIM_THRESHOLD
    if ok and sim >= BODY_SIM_THRESHOLD and token_present:
        conf = "strong"
    elif ok and (sim >= BODY_SIM_THRESHOLD or token_present):
        conf = "weak"
    else:
        conf = "none"
    # own-object control (cross only): a "strong" cross verdict requires POSITIVE
    # different-owner confirmation. No paired baseline (None) or a cross that looks
    # like the replayer's own object (False) caps it at "weak" — a genuine lead still
    # reaches the LLM but is never auto-promoted to strong. (spec §4.3)
    if replay_as == "cross" and conf == "strong" and differs_from_own is not True:
        conf = "weak"
    return {"vuln_class": vuln_class, "replay_as": replay_as, "confidence": conf,
            "replay_status": status, "body_sim": round(sim, 3),
            "owner_token_present": token_present, "differs_from_own": differs_from_own,
            "baseline_status": int(instance.get("baseline_status", 0) or 0),
            "why": _why(conf, replay_as, vuln_class, status, sim, token_present)}


def classify(*, instance: dict, baseline_body: str, cross: dict | None = None,
             unauth: dict | None = None, own_other_body=None) -> list[dict]:
    """Deterministic 3-way IDOR/BAC verdicts for one captured instance. baseline_body
    = the owner's own response body. cross/unauth = response records {status, body}
    (None = not run). own_other_body = the OTHER identity's OWN captured baseline at
    the same endpoint (or None). Returns candidate verdicts (confidence != none),
    most-severe first is the caller's concern."""
    toks = owner_tokens(instance)
    out: list[dict] = []
    for replay_as, resp, vuln_class in (("cross", cross, "idor"),
                                        ("unauth", unauth, "bac")):
        if not resp:
            continue
        oob = own_other_body if replay_as == "cross" else None
        v = _score(instance, baseline_body, resp, toks, replay_as=replay_as,
                   vuln_class=vuln_class, own_other_body=oob)
        if v["confidence"] != "none":
            out.append(v)
    return out
