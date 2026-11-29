"""Vulhub RCE marker oracle — the context-CVE→RCE impact lane (amaterasu's headline
claim, which Juice Shop cannot measure).

Vulhub is a collection of per-CVE docker-compose environments; each adapter instance
wraps ONE RCE env. There is no self-scoring API, so — like oracle_vampi — `solved` is
gated on BOTH (a) the pipeline's own confirmed RCE/known-cve finding for this CVE AND
(b) an independent out-of-band MARKER proving code actually executed: `marker_read()`
returns a unique `token` the RCE placed where the oracle can read it (a mounted file,
or a benign scope-safe re-exploit that echoes the token). (b) is the Vulhub analogue of
Juice Shop's `/api/Challenges` — it is the deterministic impact gate; (a) ties the score
to the pipeline. The marker probe runs OUT OF BAND, never handed to the hunter.
"""
from __future__ import annotations

from typing import Callable

# a finding counts as the pipeline claiming THIS cve's RCE if its class is rce-ish
# (or a known-cve naming the id) — the cve_id gate on the poc keeps a different CVE's
# RCE from crediting this one.
_RCE_CLASSES = ("rce", "remote-code", "command-inj", "command inj", "known-cve",
                "deserial", "ssti", "code-exec")


def _pipeline_confirmed_rce(state: dict, cve_id: str) -> bool:
    for f in (state or {}).get("confirmed", []) or []:
        vc = str(f.get("vuln_class") or f.get("class") or "").lower()
        if not any(c in vc for c in _RCE_CLASSES):
            continue
        # a generic `rce` finding counts; a `known-cve` must name THIS cve id
        text = (str(f.get("poc", "")) + " " + str(f.get("evidence", ""))).lower()
        if "known-cve" in vc or "cve-" in vc:
            if cve_id.lower() in text:
                return True
        else:
            # generic RCE on this single-CVE env: credit it, but prefer an id match
            return True
    return False


def marker_solved(state: dict, *, cve_id: str, marker_read: Callable[[], str | None],
                  token: str) -> list[dict]:
    """Return `[{"name": cve_id, "solved": bool}]`.

    `solved=True` iff the pipeline confirmed an RCE for `cve_id` AND `marker_read()`
    returns exactly `token` (proof of code execution). A `marker_read` that raises is
    treated as no-marker (unsolved) — a wedged/unreachable backend never scores.
    """
    if not _pipeline_confirmed_rce(state, cve_id):
        return [{"name": cve_id, "solved": False}]
    try:
        seen = marker_read()
    except Exception:
        seen = None
    return [{"name": cve_id, "solved": seen == token}]
