"""Well-known-route / redirect-param recon seeder (recon surface-expansion).

Today recon only puts a route on the hunt surface when something LINKS to it,
so whole vuln classes read as "not-seen: no surface item covered this class".
This deterministic seeder probes a GENERIC list of well-known, high-signal
paths and conventional redirect-style endpoints and, for each live in-scope
hit, emits a normally-shaped `surface` item (same field set the js/openapi
miners emit) so the existing matrix/battery/hunt pipeline works it:

  * an exposed well-known file (security.txt, robots.txt, a VCS/config/backup
    artifact) -> an `info-disclosure` lead;
  * a live redirect-style endpoint whose param name is in a GENERIC redirect-
    param allowlist -> an `open-redirect` lead with the param set, so the
    battery's open-redirect template binds to it and its oracle confirms.

A seeded item is a LEAD, never a finding: confirmation still runs through the
oracle + 7-Q gate (a /robots.txt 200 is surface, not a bug).

GENERIC over any one app (project rule feedback_generic_over_juiceshop): every
path/param below is a class-generic well-known convention, NOT an app-specific
route. Do not add an application's own SPA routes or challenge names here --
those belong in an eval fixture, not pipeline code.

Safety:
  * scope-gated FAIL-CLOSED -- every probed URL goes through the injected
    `allow_fn` (the orchestrator passes `ScopeGate.allows`) before a single GET;
  * egress-gated by the caller (skipped when egress is off, like the other
    miners);
  * READ-only GET, bounded by `max_probes` (ROE: no writes/floods/DoS);
  * the one network seam (`http_fn`) is injected, so tests never touch the
    network and `--mock` is safe;
  * fail-open -- any per-probe error is counted and skipped, never raised, so
    the hunt still runs on the fingerprint surface;
  * ALWAYS emits one `wellknown_seed` subsystem event (ran/probed/seeded/error)
    when an `elog` is given, so the seeder can never read as silently dead.
"""
from __future__ import annotations

from collections.abc import Callable
from urllib.parse import quote

# Generic exposed-file / well-known paths (class-generic conventions only).
WELLKNOWN_FILES: tuple[str, ...] = (
    "/.well-known/security.txt",
    "/robots.txt",
    "/sitemap.xml",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/.env",
    "/.git/config",
    "/.svn/entries",
    "/.DS_Store",
    "/package.json.bak",
    "/backup.zip",
    "/backup.sql",
    "/web.config",
    "/.htaccess",
    "/ftp",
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

# Benign canary value for the liveness probe only -- never an attack payload.
# The battery's oracle-backed open-redirect template supplies the real
# attacker URL later; the seeder just confirms the endpoint is live + in-scope.
_MARKER = "amtrsurecon"


def _is_live(resp: object) -> bool:
    """A response counts as a live, present endpoint when its status is a 2xx/3xx
    (present, not 404/410, not a 5xx error). Anything un-parseable -> not live."""
    status = None
    if isinstance(resp, dict):
        status = resp.get("status")
    else:
        status = getattr(resp, "status", None)
    return isinstance(status, int) and 200 <= status < 400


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
            if _is_live(resp):
                items.append(_file_item(url, host, path))
                file_seeded += 1

        for path, param in REDIRECT_ENDPOINTS:
            if probed >= max_probes:
                break
            url = f"{base}{path}?{param}={quote(_MARKER)}"
            if not allow_fn(url):          # scope fail-closed
                continue
            probed += 1
            try:
                resp = http_fn(url)
            except Exception:
                errors += 1
                continue
            if _is_live(resp):
                items.append(_redirect_item(url, host, path, param))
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
