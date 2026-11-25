"""Vuln-class focus filter — restrict a hunt (or an eval) to a chosen set of
vuln classes so the pipeline spends budget ONLY on those, instead of hunting
every class on every host.

Generic and target-agnostic: the focus is expressed as canonical class slugs
(`xss`, `broken-access-control`, `injection`, `rce`, ...) and matched through
`finding_gate.family_of`, the SAME category<->member fold the eval oracle and
the dedup gate use. So a focus of `broken-access-control` (family `access`)
matches a lead the pipeline classed as `idor` or `auth-bypass`, and a focus of
`injection` matches `sqli`/`xxe`/`ssrf` leads — the operator names the broad
class, every member is covered.

Empty/absent focus == NO restriction (hunt everything — the pre-existing
behavior). Pure, fail-open: an unparseable token folds to its own canonical
form; a classless lead is out of focus whenever ANY focus is set (a focused
run deliberately drops unclassified broad seeds to save budget).
"""
from __future__ import annotations


def _family(vc: str) -> str:
    """Fold a class label to its focus bucket: coerce editorialized/member forms
    to a canonical class FIRST (so `dom-xss`/`reflected-xss`/`api-only-xss` all
    collapse to `xss`, `rce-injection` to `rce`), then to its sibling family (so
    `idor`/`auth-bypass` -> `access`, `sqli`/`xxe`/`ssrf` -> `injection`). This is
    the SAME two-step the eval oracle's category<->member match relies on."""
    from amaterasu.agent.finding_gate import family_of
    from amaterasu.agent.vuln_catalog import coerce_vuln_class
    return family_of(coerce_vuln_class(vc))


def parse_focus(spec: str | None) -> frozenset[str]:
    """Parse a comma-separated class spec into a set of FAMILY tokens. `""`/None
    -> empty set (no restriction). Each token is folded to its family so member
    and category names both resolve to the same bucket."""
    if not spec:
        return frozenset()
    fams: set[str] = set()
    for tok in str(spec).replace(";", ",").split(","):
        tok = tok.strip()
        if not tok:
            continue
        try:
            fams.add(_family(tok))
        except Exception:
            fams.add(tok.lower())
    return frozenset(fams)


def in_focus(vuln_class, focus) -> bool:
    """True if a lead of class `vuln_class` should be hunted under `focus`.

    No focus set -> always True (hunt everything). With a focus set, a lead is
    in focus iff its family is one of the focus families; a classless lead
    (`""`/None) is OUT of focus (a focused run drops unclassified broad seeds)."""
    if not focus:
        return True
    vc = str(vuln_class or "").strip()
    if not vc:
        return False
    try:
        return _family(vc) in focus
    except Exception:
        return vc.lower() in focus


def filter_leads(leads, focus, *, key="vuln_class"):
    """Keep only the leads whose class is in focus (order-preserving). No focus
    -> the list is returned unchanged. Each lead is a dict or an object with a
    `vuln_class` attribute/key; a shape that yields no class reads as classless."""
    if not focus:
        return list(leads)
    out = []
    for lead in leads:
        try:
            if isinstance(lead, dict):
                vc = lead.get(key, "")
            else:
                vc = getattr(lead, key, "")
        except Exception:
            vc = ""
        if in_focus(vc, focus):
            out.append(lead)
    return out
