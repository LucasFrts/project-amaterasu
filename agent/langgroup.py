"""Group language-variant hosts under a canonical.

A site often serves the SAME application on a per-language subdomain
(`pt.<apex>`, `de.<apex>`, `es.<apex>`, ...). These are one app — same backend,
same code, same vulnerabilities, differing only in the `<html lang>` — so hunting
all of them is N-times wasted budget and clutters the dashboard. Detect them
deterministically by a single-label language-code prefix over an in-scope apex
that is itself a host, and mark each `variant_of` that apex (the canonical). The
pipeline then fingerprints/hunts the canonical only, and the dashboard shows one
host, not thirty-five.
"""
from __future__ import annotations

# ISO 639-1 two-letter language codes, plus the few non-ISO prefixes seen on
# real language subdomains (pol=Polish, ita=Italian, zt=zh-variant, ua=Ukrainian).
# Country/region codes (us, gb, cn, ...) are deliberately EXCLUDED: a regional
# host can be a distinct deployment with its own surface, not a mere translation.
_ISO_639_1 = {
    "aa", "ab", "ae", "af", "ak", "am", "an", "ar", "as", "av", "ay", "az", "ba",
    "be", "bg", "bh", "bi", "bm", "bn", "bo", "br", "bs", "ca", "ce", "ch", "co",
    "cr", "cs", "cu", "cv", "cy", "da", "de", "dv", "dz", "ee", "el", "en", "eo",
    "es", "et", "eu", "fa", "ff", "fi", "fj", "fo", "fr", "fy", "ga", "gd", "gl",
    "gn", "gu", "gv", "ha", "he", "hi", "ho", "hr", "ht", "hu", "hy", "hz", "ia",
    "id", "ie", "ig", "ii", "ik", "io", "is", "it", "iu", "ja", "jv", "ka", "kg",
    "ki", "kj", "kk", "kl", "km", "kn", "ko", "kr", "ks", "ku", "kv", "kw", "ky",
    "la", "lb", "lg", "li", "ln", "lo", "lt", "lu", "lv", "mg", "mh", "mi", "mk",
    "ml", "mn", "mr", "ms", "mt", "my", "na", "nb", "nd", "ne", "ng", "nl", "nn",
    "no", "nr", "nv", "ny", "oc", "oj", "om", "or", "os", "pa", "pi", "pl", "ps",
    "pt", "qu", "rm", "rn", "ro", "ru", "rw", "sa", "sc", "sd", "se", "sg", "si",
    "sk", "sl", "sm", "sn", "so", "sq", "sr", "ss", "st", "su", "sv", "sw", "ta",
    "te", "tg", "th", "ti", "tk", "tl", "tn", "to", "tr", "ts", "tt", "tw", "ty",
    "ug", "uk", "ur", "uz", "ve", "vi", "vo", "wa", "wo", "xh", "yi", "yo", "za",
    "zh", "zu",
}
LANG_CODES = frozenset(_ISO_639_1 | {"pol", "ita", "zt", "ua"})


def canonical_host(host: str, apex: str, hosts: set[str]) -> str | None:
    """Return `apex` if `host` is a single-label language variant of it (e.g.
    `pt.<apex>`) and `apex` is itself among `hosts`; else None. Deterministic —
    the first label must be a known language code and sit DIRECTLY under the apex.
    """
    host = (host or "").strip().lower()
    apex = (apex or "").strip().lower()
    if not host or not apex or host == apex:
        return None
    if not host.endswith("." + apex):
        return None
    label = host[: -(len(apex) + 1)]
    if not label or "." in label:            # must be a single label under the apex
        return None
    if label in LANG_CODES and apex in hosts:
        return apex
    return None


def group_variants(hosts, apex: str) -> dict[str, str]:
    """Map each language-variant host to its canonical apex. Non-variant hosts
    (go., vr., docs., the apex itself) are absent from the result."""
    hset = {h.strip().lower() for h in (hosts or []) if h}
    out: dict[str, str] = {}
    for h in hset:
        canon = canonical_host(h, apex, hset)
        if canon:
            out[h] = canon
    return out
