"""Well-known-route / redirect-param recon seeder (recon surface-expansion).

Today recon only puts a route on the hunt surface when something LINKS to it,
so whole vuln classes read as "not-seen: no surface item covered this class".
This deterministic seeder probes a GENERIC list of well-known, high-signal
paths and conventional redirect-style endpoints and, for each live in-scope
hit, emits a normally-shaped `surface` item (same field set the js/openapi
miners emit) so the existing matrix/battery/hunt pipeline works it:

  * an exposed well-known FILE (an exposed VCS/config/backup artifact) ->
    an `info-disclosure` lead;
  * a live redirect-style endpoint whose param name is in a GENERIC redirect-
    param allowlist -> an `open-redirect` lead with the param set, so the
    battery's open-redirect template binds to it and its oracle confirms.

A seeded item is a LEAD, never a finding: confirmation still runs through the
oracle + 7-Q gate.

GENERIC over any one app (project rule feedback_generic_over_juiceshop): every
path/param below is a class-generic well-known convention, NOT an app-specific
route. Public-by-design files (security.txt/robots.txt/sitemap.xml/crossdomain/
clientaccesspolicy) are NOT probed -- a 200 on them is the intended state, not a
disclosure, so seeding them is pure FP noise. Do not add an application's own
SPA routes, challenge names, or app-specific paths (e.g. /ftp) here.

False-positive discipline (seeds are leads, but a lead on every catch-all host
is still noise the oracle must then burn budget killing):
  * FILES are live on a 2xx ONLY -- a 3xx redirect is NOT an exposed file;
  * before seeding any file the seeder baselines ONE random bogus path and only
    seeds a well-known file whose response is MATERIALLY DIFFERENT (status /
    content-length bucket / content-type / body) from that soft-404 baseline,
    so a catch-all-200 host seeds nothing (mirrors nxdomain_probe's "materially
    + repeatably different from the edge default" discipline);
  * a config/VCS/backup file whose body is HTML is a catch-all/SPA page, not the
    real file, and is rejected (content-sanity).

Safety:
  * scope-gated FAIL-CLOSED -- every probed URL goes through the injected
    `allow_fn` (the orchestrator passes `ScopeGate.allows`) before a single GET;
  * egress-gated by the caller (skipped when egress is off, like the other
    miners);
  * READ-only GET, bounded by `max_probes` (ROE: no writes/floods/DoS);
  * the one network seam (`http_fn`) is injected -- it returns
    {"status","body","content_type"}, and it NEVER follows a redirect (the
    orchestrator's real seam builds a no-redirect opener, so a 3xx comes back as
    its own status and the Location is never fetched / never scope-escapes). So
    tests never touch the network and `--mock` is safe;
  * fail-open -- any per-probe error is counted and skipped, never raised, so
    the hunt still runs on the fingerprint surface;
  * ALWAYS emits one `wellknown_seed` subsystem event (ran/probed/seeded/error)
    when an `elog` is given, so the seeder can never read as silently dead.
"""
from __future__ import annotations

import secrets
from collections.abc import Callable
from difflib import SequenceMatcher
from urllib.parse import quote

# Generic exposed-FILE paths -- GENUINELY SENSITIVE conventions only. Public-by-
# design files are deliberately absent (see the module docstring), and so are
# app-specific paths (feedback_generic_over_juiceshop).
WELLKNOWN_FILES: tuple[str, ...] = (
    "/.env",
    "/.git/config",
    "/.svn/entries",
    "/.DS_Store",
    "/package.json.bak",
    "/backup.zip",
    "/backup.sql",
    "/web.config",
    "/.htaccess",
)

# Files whose real contents can NEVER be an HTML document -- a config / VCS /
# backup artifact. An HTML body on one of these paths is a catch-all / SPA
# fallback page, not the file, so it must NOT be seeded (content-sanity gate).
_NONHTML_FILE_HINTS: tuple[str, ...] = (
    ".env", ".git/", ".svn/", "web.config", ".htaccess", ".bak", "backup.",
)

# Generic redirect-param allowlist (an endpoint/param whose NAME is one of these
# is a candidate open-redirect sink). Lowercase, since param matching is
# case-insensitive downstream (endpoint_matrix / battery param_profile).
REDIRECT_PARAMS: tuple[str, ...] = (
    "to", "url", "redirect", "redirect_uri", "next",
    "return", "returnurl", "dest", "destination", "continue",
)

# Conventional redirect-style endpoint paths, each paired with a generic
# redirect param to probe it with. All params are drawn from REDIRECT_PARAMS.
# These are framework-agnostic login/logout/redirect conventions -- never an
# app's own named routes.
REDIRECT_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("/", "redirect"),
    ("/login", "next"),
    ("/logout", "returnurl"),
    ("/signin", "redirect_uri"),
    ("/redirect", "url"),
    ("/auth/login", "return"),
    ("/account/login", "to"),
)

# Hard ROE ceiling on how many GETs the seeder may ever issue per host.
MAX_PROBES = 24

# Benign canary value for the redirect-endpoint LIVENESS probe only -- never an
# attack payload, and never baked into the seeded url (fix #5: the battery's
# executor injects the real attacker URL into a CLEAN endpoint, so a pre-filled
# marker value would duplicate the param -- `next=marker&next=<payload>`).
_MARKER = "amtrsurecon"

# Body-similarity threshold (0..1, lower = more similar): a well-known file
# whose response body is at least this similar to the soft-404 baseline is the
# same catch-all page, not a distinct file. Mirrors nxdomain_probe.
_SIMILARITY_THRESHOLD = 0.90


# ── response accessors (the seam returns a dict, but be object-tolerant) ──────

def _status(resp: object) -> int | None:
    val = resp.get("status") if isinstance(resp, dict) else getattr(resp, "status", None)
    try:
        return int(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _body(resp: object) -> str:
    val = resp.get("body") if isinstance(resp, dict) else getattr(resp, "body", "")
    return val or "" if isinstance(val, str) else ""


def _ctype(resp: object) -> str:
    if isinstance(resp, dict):
        val = resp.get("content_type") or resp.get("content-type") or ""
    else:
        val = getattr(resp, "content_type", "") or ""
    return str(val).split(";", 1)[0].strip().lower()


def _length(resp: object) -> int:
    if isinstance(resp, dict) and resp.get("length") is not None:
        try:
            return int(resp["length"])
        except (TypeError, ValueError):
            pass
    return len(_body(resp))


def _len_bucket(n: int) -> int:
    """Coarse content-length bucket so minor per-path variation in a catch-all
    page does not read as 'materially different'."""
    if n <= 0:
        return 0
    if n < 128:
        return 1
    if n < 1024:
        return 2
    if n < 16384:
        return 3
    if n < 262144:
        return 4
    return 5


def _sig(resp: object) -> tuple:
    return (_status(resp), _len_bucket(_length(resp)), _ctype(resp))


def _materially_differs(baseline: object | None, resp: object) -> bool:
    """True when `resp` is NOT just the host's catch-all page: its (status,
    content-length bucket, content-type) differs from the soft-404 baseline, or
    (same coarse signature) its body is < threshold similar. No baseline (None)
    -> cannot tell a real file from a catch-all, so fail-closed (do not seed)."""
    if baseline is None:
        return False
    if _sig(resp) != _sig(baseline):
        return True
    return SequenceMatcher(None, _body(baseline), _body(resp)).ratio() < _SIMILARITY_THRESHOLD


def _is_file_live(resp: object) -> bool:
    """A well-known FILE counts as exposed only on a 2xx -- a 3xx redirect points
    elsewhere and is NOT an exposed file; a 4xx/5xx is absent/broken."""
    status = _status(resp)
    return isinstance(status, int) and 200 <= status < 300


def _is_endpoint_live(resp: object) -> bool:
    """A redirect-style ENDPOINT counts as present on a 2xx OR 3xx -- the
    endpoint existing is enough to seed an oracle-gated open-redirect lead."""
    status = _status(resp)
    return isinstance(status, int) and 200 <= status < 400


def _looks_html(body: str) -> bool:
    head = (body or "").lstrip()[:512].lower()
    return "<!doctype html" in head or "<html" in head


def _must_be_nonhtml(path: str) -> bool:
    lpath = path.lower()
    return any(hint in lpath for hint in _NONHTML_FILE_HINTS)


def _file_item(url: str, host: str, path: str) -> dict:
    return {
        "url": url, "host": host, "param": "",
        "vuln_class": "info-disclosure", "impact_tier": 2, "rank_boost": 2,
        "method": "GET", "resource": path, "sensitive": True,
        "case": "wellknown-file", "source": "wellknown-probe",
    }


def _redirect_item(url: str, host: str, path: str, param: str) -> dict:
    return {
        "url": url, "host": host, "param": param, "params": [param],
        "vuln_class": "open-redirect", "impact_tier": 2, "rank_boost": 1,
        "method": "GET", "resource": path,
        "case": "redirect-param", "source": "wellknown-probe",
    }


def probe_and_seed(
    base_url: str,
    host: str,
    *,
    allow_fn: Callable[[str], bool],
    http_fn: Callable[[str], object],
    elog: object | None = None,
    max_probes: int = MAX_PROBES,
    phase: str = "recon",
) -> list[dict]:
    """Probe the generic well-known list + redirect endpoints over `http_fn`,
    scope-gated by `allow_fn` (fail-closed), and return normally-shaped surface
    items for every live in-scope hit. Bounded by `max_probes`, read-only GET.

    Files are seeded 2xx-only, content-sanitised, and only when materially
    different from a soft-404 baseline (catch-all-200 hosts seed nothing).
    Redirect endpoints seed on 2xx/3xx with a CLEAN url (no pre-filled marker).

    Always emits one `wellknown_seed` subsystem event when `elog` is given,
    even on total failure, so the seeder is never silently dead.
    """
    base = (base_url or ("https://" + host)).rstrip("/")
    items: list[dict] = []
    probed = 0
    errors = 0
    file_seeded = 0
    redirect_seeded = 0
    error_repr: str | None = None

    try:
        # Soft-404 / catch-all baseline: probe ONE known-bogus random path first.
        # A well-known file is only seeded when it differs materially from this
        # baseline, so a host that answers 200 for everything seeds no files.
        baseline = None
        if probed < max_probes:
            baseline_url = base + "/amtrsu-" + secrets.token_hex(6) + "-404"
            if allow_fn(baseline_url):     # scope fail-closed (count a real GET)
                probed += 1
                try:
                    baseline = http_fn(baseline_url)
                except Exception:
                    errors += 1
                    baseline = None

        for path in WELLKNOWN_FILES:
            if probed >= max_probes:
                break
            url = base + path
            if not allow_fn(url):          # scope fail-closed
                continue
            probed += 1
            try:
                resp = http_fn(url)
            except Exception:
                errors += 1
                continue
            if not _is_file_live(resp):               # 2xx only
                continue
            if not _materially_differs(baseline, resp):   # catch-all / soft-404
                continue
            if _must_be_nonhtml(path) and _looks_html(_body(resp)):  # content-sanity
                continue
            items.append(_file_item(url, host, path))
            file_seeded += 1

        for path, param in REDIRECT_ENDPOINTS:
            if probed >= max_probes:
                break
            # Probe WITH the marker (better liveness signal for a redirect sink),
            # but SEED a CLEAN url so the battery injects its payload without
            # duplicating the param (fix #5).
            probe_url = f"{base}{path}?{param}={quote(_MARKER)}"
            if not allow_fn(probe_url):    # scope fail-closed
                continue
            probed += 1
            try:
                resp = http_fn(probe_url)
            except Exception:
                errors += 1
                continue
            if _is_endpoint_live(resp):
                items.append(_redirect_item(base + path, host, path, param))
                redirect_seeded += 1
    except Exception as exc:               # never raise into recon
        error_repr = repr(exc)

    if elog is not None:
        try:
            counters: dict = {
                "source": "seed_surface", "ran": True, "probed": probed,
                "seeded": len(items), "file_seeded": file_seeded,
                "redirect_seeded": redirect_seeded, "errors": errors,
            }
            if error_repr is not None:
                counters["error"] = error_repr
            elog.subsystem("wellknown_seed", host=host, phase=phase, **counters)
        except Exception:
            pass                            # telemetry never breaks the hunt

    return items
