"""Deterministic subdomain-takeover (dangling-CNAME) oracle — DETECTION ONLY.

A subdomain whose `CNAME` points to a de-provisioned third-party service
(GitHub Pages, S3, Heroku, Fastly, Azure, …) that answers with a documented
"unclaimed / no such bucket / no such app" fingerprint is a takeover candidate:
an attacker could re-register the dangling resource and serve content under the
target's trusted domain.

This module is a *signature oracle*, not an LLM judgment call — in the spirit of
amaterasu's "deterministic code wherever possible" design. It CONFIRMS a
candidate on either of two independent, mutually-corroborating signals, each of
which needs TWO facts to line up:

  1. **HTTP unclaimed-signature** — the CNAME points into a known-takeoverable
     provider AND the HTTP body carries that provider's exact documented
     "unclaimed" string (S3 `NoSuchBucket`, GitHub Pages
     `There isn't a GitHub Pages site here`, Heroku `No such app`, …).
  2. **DNS dangling** — the CNAME points into a provider that goes fully
     unresolvable when deprovisioned AND the CNAME target itself returns
     NXDOMAIN (no A record), i.e. the classic dangling CNAME with no HTTP server
     left to fingerprint.

False-positive safety is structural: a *live* site on the same provider returns
its real content (no unclaimed signature) and its CNAME target still resolves,
so it matches NEITHER path and is reported `confirmed=False` (a lead, not a
finding). A CNAME to a non-provider host, or no CNAME at all, is not a candidate.

Rules of engagement: this is DETECTION ONLY. The oracle resolves DNS and issues
a single GET against the *in-scope* subdomain. It NEVER attempts to claim,
register, or deploy to the dangling resource — there is no such code path here.

All DNS/HTTP is injected (`resolve_cname` / `resolve_a` / `http_get`) so the
oracle is unit-testable with fakes and does no real network I/O in tests.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Provider:
    """One takeoverable third-party service.

    cname_suffixes: dotted suffixes a dangling CNAME points at (matched on a
        label boundary, so `fastly.net` matches `x.map.fastly.net` but never
        `notfastly.net`).
    body_signatures: provider-specific "unclaimed" strings; matched
        case-insensitively as substrings of the HTTP body.
    nxdomain_vulnerable: True when the provider's CNAME target itself goes
        NXDOMAIN on deprovisioning (enables the DNS-dangling confirmation path).
    """
    name: str
    cname_suffixes: tuple[str, ...]
    body_signatures: tuple[str, ...]
    nxdomain_vulnerable: bool = False
    severity: str = "medium"


# Curated fingerprint set — drawn from the `subdomain-takeover` skill's provider
# table and the community can-i-take-over-xyz corpus. Signatures are kept
# specific enough that a live site on the same provider cannot match them.
PROVIDERS: tuple[Provider, ...] = (
    Provider("aws-s3",
             ("s3.amazonaws.com", "s3-website", "amazonaws.com"),
             ("NoSuchBucket", "The specified bucket does not exist"),
             severity="high"),
    Provider("github-pages",
             ("github.io",),
             ("There isn't a GitHub Pages site here",
              "For root URLs (like http://example.com/) you must provide an index.html file"),
             severity="high"),
    Provider("gitlab-pages",
             ("gitlab.io",),
             ("The page you're looking for could not be found",),
             severity="medium"),
    Provider("heroku",
             ("herokuapp.com", "herokudns.com", "herokussl.com"),
             ("No such app", "There's nothing here, yet."),
             nxdomain_vulnerable=True, severity="high"),
    Provider("fastly",
             ("fastly.net",),
             ("Fastly error: unknown domain",
              "Please check that this domain has been added to a service"),
             severity="high"),
    Provider("shopify",
             ("myshopify.com",),
             ("Sorry, this shop is currently unavailable",),
             severity="medium"),
    Provider("uservoice",
             ("uservoice.com",),
             ("This UserVoice subdomain is currently available",),
             severity="medium"),
    Provider("wordpress",
             ("wordpress.com",),
             ("Do you want to register",),
             severity="medium"),
    Provider("azure",
             ("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com",
              "trafficmanager.net", "azure-api.net", "azureedge.net",
              "blob.core.windows.net"),
             ("404 Web Site not found",),
             nxdomain_vulnerable=True, severity="high"),
    Provider("zendesk",
             ("zendesk.com",),
             ("Help Center Closed", "this help center no longer exists"),
             severity="medium"),
    Provider("vercel",
             ("vercel-dns.com", "vercel.app"),
             ("DEPLOYMENT_NOT_FOUND", "The deployment could not be found"),
             nxdomain_vulnerable=True, severity="high"),
    Provider("tumblr",
             ("domains.tumblr.com",),
             ("Whatever you were looking for doesn't currently exist at this address",),
             severity="low"),
    Provider("bitbucket",
             ("bitbucket.io",),
             ("Repository not found",),
             severity="medium"),
    Provider("pantheon",
             ("pantheonsite.io",),
             ("The gods are wise, but do not know of the site which you seek",
              "404 error unknown site"),
             severity="medium"),
    Provider("ghost",
             ("ghost.io",),
             ("Domain error", "The thing you were looking for is no longer here"),
             severity="medium"),
    Provider("surge",
             ("surge.sh",),
             ("project not found",),
             severity="medium"),
    Provider("readthedocs",
             ("readthedocs.io",),
             ("unknown to Read the Docs",),
             severity="medium"),
)


@dataclass(frozen=True)
class TakeoverResult:
    """Outcome of checking one host. `confirmed=False` with a provider set is a
    lead (CNAME into a provider, but no unclaimed signal) — not a finding."""
    host: str
    cname: str
    provider: str
    confirmed: bool
    path: str | None            # "http-signature" | "dns-dangling" | None
    severity: str
    signature: str              # the matched unclaimed signature (http path)
    status: int | None          # HTTP status observed, if any
    cname_target_resolves: bool


def _suffix_match(cname: str, suffix: str) -> bool:
    """True iff `suffix` is `cname` or a label-boundary suffix of it. Guards
    against `notfastly.net` matching `fastly.net`."""
    return cname == suffix or cname.endswith("." + suffix)


def _match_provider(cname: str, providers=PROVIDERS) -> Provider | None:
    for p in providers:
        if any(_suffix_match(cname, s) for s in p.cname_suffixes):
            return p
    return None


def _match_signature(body: str, provider: Provider) -> str:
    low = (body or "").lower()
    for sig in provider.body_signatures:
        if sig.lower() in low:
            return sig
    return ""


def _norm_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def check_host(host: str, *, resolve_cname, http_get, resolve_a=None,
               in_scope_fn=None, providers=PROVIDERS) -> TakeoverResult | None:
    """Check one subdomain for a dangling-CNAME takeover.

    Seams (all injected; never real network in tests):
      resolve_cname(host) -> str | None        the host's CNAME target (or None)
      http_get(url)       -> (status, body) | None   None = connection failed
      resolve_a(name)     -> list[str]         A records ([] = NXDOMAIN); optional

    Returns None when `host` is not even a candidate (no CNAME, or CNAME to a
    non-provider host, or out of scope). Returns a TakeoverResult otherwise;
    `.confirmed` is True only when an unclaimed signal is proven.
    """
    h = _norm_host(host)
    if not h:
        return None
    # SCOPE: only in-scope hosts are ever touched (detection included). Checked
    # BEFORE any DNS/HTTP seam is called, fail-closed.
    if in_scope_fn is not None and not in_scope_fn("https://" + h):
        return None

    cname = resolve_cname(h)
    if not cname:
        return None
    cname = _norm_host(cname)
    provider = _match_provider(cname, providers)
    if provider is None:
        return None  # CNAME to a non-provider host (or self) — not a takeover case

    # Path 1 — HTTP unclaimed-signature. A single GET against the in-scope host.
    status: int | None = None
    body = ""
    try:
        resp = http_get("https://" + h)
    except Exception:
        resp = None
    if resp is not None:
        status, body = resp[0], (resp[1] or "")
    signature = _match_signature(body, provider)

    # Path 2 — DNS dangling (NXDOMAIN on the CNAME target). Only meaningful for
    # providers that go unresolvable on deprovisioning, and only when we were
    # given a resolver. Fail-closed: if the A lookup errors, assume it resolves
    # (do not confirm on uncertainty).
    cname_target_resolves = True
    if resolve_a is not None:
        try:
            cname_target_resolves = bool(resolve_a(cname))
        except Exception:
            cname_target_resolves = True
    dns_dangling = (provider.nxdomain_vulnerable and resolve_a is not None
                    and not cname_target_resolves)

    confirmed = False
    path: str | None = None
    if signature:
        confirmed, path = True, "http-signature"
    elif dns_dangling:
        confirmed, path = True, "dns-dangling"

    return TakeoverResult(
        host=h, cname=cname, provider=provider.name, confirmed=confirmed,
        path=path, severity=provider.severity, signature=signature,
        status=status, cname_target_resolves=cname_target_resolves)


def _poc(r: TakeoverResult) -> str:
    """Detection-only reproduction: resolve the CNAME, GET the in-scope host,
    observe the provider's unclaimed signal. NEVER includes a claim step."""
    lines = [
        f"# Dangling-CNAME subdomain takeover — {r.host} (provider: {r.provider})",
        f"$ dig +short CNAME {r.host}",
        f"{r.cname}.",
    ]
    if r.path == "http-signature":
        lines += [
            f"$ curl -sk https://{r.host}",
            f"# response body contains the {r.provider} unclaimed signature:",
            f'#   "{r.signature}"',
            "# -> the third-party resource is de-provisioned and unclaimed.",
        ]
    elif r.path == "dns-dangling":
        lines += [
            f"$ dig +short A {r.cname}",
            "# (empty — NXDOMAIN) the CNAME target no longer resolves.",
            f"# -> {r.host} dangles at a de-provisioned {r.provider} resource.",
        ]
    lines.append(
        "# DETECTION ONLY — the dangling resource was NOT claimed/registered (ROE).")
    return "\n".join(lines)


def as_finding(r: TakeoverResult) -> dict:
    """Confirmed finding in the blackboard's finding shape (vuln_class / severity
    / poc / evidence / confidence / host / url)."""
    ev_bits = [f"CNAME {r.host} -> {r.cname} ({r.provider})"]
    if r.path == "http-signature":
        ev_bits.append(f'unclaimed signature matched: "{r.signature}"')
    elif r.path == "dns-dangling":
        ev_bits.append("CNAME target returns NXDOMAIN (dangling)")
    if r.status is not None:
        ev_bits.append(f"http status {r.status}")
    return {
        "vuln_class": "subdomain-takeover",
        "severity": r.severity,
        "confidence": "strong" if r.confirmed else "weak",
        "host": r.host,
        "url": f"https://{r.host}",
        "poc": _poc(r),
        "evidence": "; ".join(ev_bits),
        "provider": r.provider,
        "cname": r.cname,
        "detection_path": r.path,
        "source": "subdomain-takeover-oracle",
    }


def as_surface(r: TakeoverResult) -> dict:
    """Surface-entry shape (url / param / vuln_class / source / case) for a
    CNAME-into-provider lead, confirmed or not."""
    return {
        "url": f"https://{r.host}",
        "param": "",
        "vuln_class": "subdomain-takeover",
        "resource": r.cname,
        "source": "subdomain-takeover-oracle",
        "case": "dangling-cname",
        "confirmed": r.confirmed,
    }


def scan_hosts(hosts, *, resolve_cname, http_get, resolve_a=None,
               in_scope_fn=None, providers=PROVIDERS) -> list[dict]:
    """Check many hosts; return CONFIRMED takeover findings only (in finding
    shape). Non-candidate and unconfirmed hosts are dropped. Never raises on a
    single bad host — each check is isolated."""
    out: list[dict] = []
    for host in hosts or []:
        try:
            r = check_host(host, resolve_cname=resolve_cname, http_get=http_get,
                           resolve_a=resolve_a, in_scope_fn=in_scope_fn,
                           providers=providers)
        except Exception:
            continue
        if r is not None and r.confirmed:
            out.append(as_finding(r))
    return out
