"""Load + validate battery templates from YAML; match them to a host.

Loading is fail-soft at the directory level (a malformed file is skipped and
logged, never crashes the battery) but fail-closed at the file level
(`load_template_file` raises on a missing required field).
"""

from __future__ import annotations

import fnmatch
import logging
from pathlib import Path

import yaml

from .schema import Match, OracleSpec, Send, Template

log = logging.getLogger("amaterasu.battery.loader")

_TEMPLATE_ROOT = Path(__file__).resolve().parent / "templates"
_REQUIRED = ("id", "vuln_class", "send", "oracle")


def load_template_file(path: Path) -> Template:
    """Parse one template YAML into a Template. Raise ValueError if malformed."""
    raw = yaml.safe_load(Path(path).read_text())
    if not isinstance(raw, dict):
        raise ValueError(f"template {path}: not a mapping")
    missing = [k for k in _REQUIRED if k not in raw]
    if missing:
        raise ValueError(f"template {path}: missing required field(s) {missing}")

    m = raw.get("match") or {}
    s = raw["send"] or {}
    o = raw["oracle"] or {}
    if not isinstance(s, dict) or not isinstance(o, dict):
        raise ValueError(f"template {path}: send/oracle must be mappings")

    match = Match(
        tech_sig=list(m.get("tech_sig") or ["*"]),
        param_profile=list(m.get("param_profile") or []),
        path_profile=list(m.get("path_profile") or []),
    )
    send = Send(
        method=str(s.get("method", "GET")).upper(),
        inject_at=str(s.get("inject_at", "param")),
        payload_ref=s.get("payload_ref"),
        payload=s.get("payload"),
        content_type=s.get("content_type"),
        header_name=s.get("header_name"),
    )
    oracle = OracleSpec(
        type=str(o.get("type", "diff")),
        expect=o.get("expect"),
        marker=o.get("marker"),
        confirm=list(o.get("confirm") or []),
    )
    return Template(
        id=str(raw["id"]),
        vuln_class=str(raw["vuln_class"]),
        match=match,
        send=send,
        oracle=oracle,
        impact_tier=str(raw.get("impact_tier", "medium")),
        tier=str(raw.get("tier", "weak")),
        safety=str(raw.get("safety", "read-only")),
    )


def load_templates(root: Path | None = None) -> list[Template]:
    """Load every *.yaml template under `root` (default: bundled templates/).

    Malformed files are skipped with a log line, not raised.
    """
    base = Path(root) if root is not None else _TEMPLATE_ROOT
    out: list[Template] = []
    for path in sorted(base.rglob("*.yaml")):
        try:
            out.append(load_template_file(path))
        except Exception as exc:  # noqa: BLE001 - fail-soft per-file
            log.warning("skipping malformed template %s: %s", path, exc)
    return out


# --- host/param matching ----------------------------------------------------


def host_tech(fingerprint: dict) -> dict:
    """Lowercased tech view for glob matching (server/waf/products/lang).

    Same shape `endpoint_matrix.endpoint_vuln_classes` accepts as `host_tech`.
    """
    fp = fingerprint or {}

    def _low(v):
        return str(v).lower() if v is not None else ""

    products = fp.get("products") or fp.get("tech") or []
    if isinstance(products, str):
        products = [products]
    return {
        "server": _low(fp.get("server")),
        "waf": _low(fp.get("waf")),
        "products": [str(p).lower() for p in products],
        "lang": _low(fp.get("lang") or fp.get("language")),
    }


def _tech_str(ht: dict) -> str:
    parts = [ht.get("server", ""), ht.get("waf", ""), ht.get("lang", "")]
    parts.extend(ht.get("products", []))
    return " ".join(p for p in parts if p)


def _tech_matches(tech_sig: list[str], ht: dict) -> bool:
    tech = _tech_str(ht)
    for pat in tech_sig or ["*"]:
        p = str(pat).lower()
        if p == "*":
            return True
        if not tech:
            continue
        if fnmatch.fnmatch(tech, p) or p in tech:
            return True
    return False


def match_templates(templates: list[Template], *, host_tech: dict,
                    endpoints: list[dict]) -> list[tuple[Template, dict]]:
    """Pair each applicable template with the endpoint (or synthesized path) it binds to.

    - param templates bind to any endpoint carrying a `param_profile` param
      (the bound endpoint gains a `bound_param` key);
    - path templates (e.g. disclosure/lfi) synthesize a host-level endpoint per
      `path_profile` entry — no discovered endpoint needed;
    - header/body templates with neither profile bind once at the apex `/`.
    """
    out: list[tuple[Template, dict]] = []
    for t in templates:
        if not _tech_matches(t.match.tech_sig, host_tech):
            continue
        if t.match.param_profile:
            wanted = {p.lower() for p in t.match.param_profile}
            for ep in endpoints:
                params = {str(p).lower() for p in (ep.get("params") or [])}
                hit = wanted & params
                if hit:
                    bound = dict(ep)
                    bound["bound_param"] = sorted(hit)[0]
                    out.append((t, bound))
        elif t.match.path_profile:
            for frag in t.match.path_profile:
                out.append((t, {"method": t.send.method, "path": frag, "params": [], "url": None}))
        else:
            out.append((t, {"method": t.send.method, "path": "/", "params": [], "url": None}))
    return out
