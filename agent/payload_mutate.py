"""Deterministic payload mutators: encoding/obfuscation variants of a base payload.

Pure string transforms, no LLM, no network. Each mutator is `str -> str | None`;
None means "not applicable to this payload" (e.g. a space mutator on a payload with
no space). `expand` turns one base payload into a small, deduped, capped set of
variants for a vuln class, preserving the oracle marker unless the mutator is a
whole-wire encoder the server decodes for us."""
from __future__ import annotations

import base64
import gzip
import re
from urllib.parse import quote

from amaterasu.agent.config import PAYLOAD_MAX_VARIANTS_PER_BASE

_IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def _url(p: str) -> str:
    return quote(p, safe="")


def _double_url(p: str) -> str:
    return quote(quote(p, safe=""), safe="")


def _html_entity(p: str) -> str:
    return "".join(f"&#x{ord(c):x};" for c in p)


def _from_char_code(p: str) -> str:
    return "String.fromCharCode(" + ",".join(str(ord(c)) for c in p) + ")"


def _unicode_esc(p: str) -> str:
    return "".join(f"\\u{ord(c):04x}" for c in p)


def _case_mix(p: str) -> str | None:
    if not any(c.isalpha() for c in p):
        return None
    out, upper = [], True
    for c in p:
        if c.isalpha():
            out.append(c.upper() if upper else c.lower())
            upper = not upper
        else:
            out.append(c)
    return "".join(out)


def _sql_comment_split(p: str) -> str | None:
    return p.replace(" ", "/**/") if " " in p else None


def _whitespace_alt(p: str) -> str | None:
    return p.replace(" ", "%0a") if " " in p else None


def _ifs_sub(p: str) -> str | None:
    return p.replace(" ", "${IFS}") if " " in p else None


def _quote_split(p: str) -> str | None:
    if not p or not p[0].isalpha():
        return None
    return p[0] + "''" + p[1:]


def _b64(p: str) -> str:
    return base64.b64encode(p.encode()).decode()


def _gzip_b64(p: str) -> str:
    return base64.b64encode(gzip.compress(p.encode())).decode()


# NOTE: a `echo <b64>|base64 -d|sh` wrapper mutator used to live here. It is gone
# on purpose: its output always matches the gate's `persistence` rule (`|sh`), so it
# could never reach the hunter — it only burned a variant slot per base payload and
# emitted a spurious payload_rejected event.


def _nested_template(p: str) -> str | None:
    return p.replace("${", "${${::-}", 1) if "${" in p else None


def _ip_decimal(p: str) -> str | None:
    m = _IPV4.search(p)
    if not m:
        return None
    a, b, c, d = (int(x) for x in m.groups())
    return p[:m.start()] + str((a << 24) + (b << 16) + (c << 8) + d) + p[m.end():]


def _ip_hex(p: str) -> str | None:
    m = _IPV4.search(p)
    if not m:
        return None
    a, b, c, d = (int(x) for x in m.groups())
    return p[:m.start()] + hex((a << 24) + (b << 16) + (c << 8) + d) + p[m.end():]


def _ipv6_mapped(p: str) -> str | None:
    m = _IPV4.search(p)
    if not m:
        return None
    return p[:m.start()] + f"[::ffff:{m.group(0)}]" + p[m.end():]


def _at_userinfo(p: str) -> str | None:
    m = re.match(r"(https?://)(?!.*@)(.+)", p, re.S)
    return f"{m.group(1)}amaterasu@{m.group(2)}" if m else None


def _proto_alt(p: str) -> str | None:
    return p.replace("__proto__", "constructor.prototype") if "__proto__" in p else None


def _param_entity(p: str) -> str | None:
    out, n = re.subn(r"<!ENTITY\s+(\w+)\s+SYSTEM", r"<!ENTITY % \1 SYSTEM", p, count=1)
    return out if n else None


def _utf16(p: str) -> str | None:
    if "<?xml" not in p and "<!" not in p:
        return None
    decl = '<?xml version="1.0" encoding="UTF-16"?>'
    body = re.sub(r"<\?xml[^>]*\?>", "", p, count=1)
    return decl + body


def _json_op_alt(p: str) -> str | None:
    m = re.fullmatch(r'\s*\{\s*"(\$\w+)"\s*:\s*("[^"]*"|\w+)\s*\}\s*', p)
    if not m:
        return None
    return f"[{m.group(1)}]={m.group(2).strip(chr(34))}"


MUTATORS = {
    "url": _url, "double_url": _double_url, "html_entity": _html_entity,
    "from_char_code": _from_char_code, "unicode_esc": _unicode_esc,
    "case_mix": _case_mix, "sql_comment_split": _sql_comment_split,
    "whitespace_alt": _whitespace_alt, "ifs_sub": _ifs_sub,
    "quote_split": _quote_split, "base64": _b64, "gzip_b64": _gzip_b64,
    "nested_template": _nested_template,
    "ip_decimal": _ip_decimal, "ip_hex": _ip_hex, "ipv6_mapped": _ipv6_mapped,
    "at_userinfo": _at_userinfo, "proto_alt": _proto_alt,
    "param_entity": _param_entity, "utf16": _utf16, "json_op_alt": _json_op_alt,
}

# Encoders the server decodes before the payload executes: the literal marker is
# absent from the wire bytes but still observable in the response, so a variant that
# "loses" the marker is legitimate here (and only here).
MARKER_TRANSPARENT = frozenset({"base64", "gzip_b64", "html_entity",
                                "from_char_code", "unicode_esc", "url", "double_url"})

MUTATORS_FOR_CLASS = {
    "xss": ("url", "double_url", "html_entity", "from_char_code", "unicode_esc",
            "case_mix"),
    "sqli": ("sql_comment_split", "case_mix", "whitespace_alt", "url", "double_url"),
    "ssti": ("unicode_esc", "nested_template", "url"),
    "rce": ("ifs_sub", "quote_split", "url"),
    "command-injection": ("ifs_sub", "quote_split", "url"),
    "deserialization": ("base64", "gzip_b64", "url"),
    "xxe": ("utf16", "param_entity"),
    "ssrf": ("ip_decimal", "ip_hex", "ipv6_mapped", "at_userinfo"),
    "nosqli": ("json_op_alt", "unicode_esc"),
    "prototype-pollution": ("proto_alt", "url"),
}


def expand(payload: str, vuln_class: str, *, cap: int = PAYLOAD_MAX_VARIANTS_PER_BASE,
           marker: str | None = None) -> list[tuple[str, list[str]]]:
    """Base payload + up to `cap` deduped variants, as (text, encodings) pairs."""
    if not isinstance(payload, str) or not payload:
        return []
    out: list[tuple[str, list[str]]] = [(payload, [])]
    seen = {payload}
    for name in MUTATORS_FOR_CLASS.get(str(vuln_class).strip().lower(), ()):
        if len(out) > cap:
            break
        try:
            variant = MUTATORS[name](payload)
        except Exception:
            variant = None
        if not variant or variant in seen:
            continue
        if marker and marker not in variant and name not in MARKER_TRANSPARENT:
            continue                      # oracle would be unobservable — drop it
        seen.add(variant)
        out.append((variant, [name]))
    return out[:cap + 1]
