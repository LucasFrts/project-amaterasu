"""Deterministic application of a Strategist TargetTheory to the live hunt loop
(spec §3.4). ZERO LLM: boost/kill the current Worklist, route the theory's
concrete next_leads to the right host (current worklist or a cross-host pending
queue), all scope-gated through Worklist.push. Never raises — a bad theory
degrades to a no-op so the hunt is never blocked."""
from __future__ import annotations

from urllib.parse import urlparse

from amaterasu.agent.pivots import Lead, make_lead


class PendingLeads:
    """Cross-host buffer: a hypothesis formed while hunting host A can spawn a lead
    for host B; it waits here until B is hunted. Scope is enforced when B drains
    these into its Worklist (via Worklist.push), never here."""

    def __init__(self):
        self._by_host: dict[str, list[Lead]] = {}

    def add(self, host: str, leads: list[Lead]) -> None:
        if not host or not leads:
            return
        self._by_host.setdefault(host, []).extend(leads)

    def drain(self, host: str) -> list[Lead]:
        return self._by_host.pop(host, [])


def _lead_from(nl: dict, make_lead_fn) -> Lead | None:
    url = str(nl.get("url", "")).strip()
    if not url:
        return None
    # Scope must be enforced on the URL's real destination host, not the LLM's
    # claimed "host" field — Worklist.push scope-gates on lead.host, so if we
    # trusted the claimed host a lead claiming an in-scope host but pointing its
    # url at an out-of-scope host would slip past the gate and get hunted.
    # For legitimate leads the claimed host equals the URL host, so routing
    # (lead.host == current_host) is unaffected; only a mismatched/malicious
    # lead is rerouted or rejected.
    host = (urlparse(url).hostname or "").strip() or str(nl.get("host", "")).strip()
    if not host:
        return None
    return make_lead_fn(url=url, host=host, param=str(nl.get("param", "")),
                        vuln_class=str(nl.get("vuln_class", "")),
                        case="theory", signal=True)


def apply_theory_effects(theory, *, worklist, pending, current_host,
                         make_lead_fn=make_lead) -> dict:
    out = {"killed": 0, "spawned_here": 0, "spawned_pending": 0}
    if theory is None:
        return out
    try:
        out["killed"] = worklist.reprioritize(
            boost_class=theory.boost_class(), drop_classes=theory.drop_classes())
        for nl in theory.next_leads:
            if not isinstance(nl, dict):
                continue
            lead = _lead_from(nl, make_lead_fn)
            if lead is None:
                continue
            if not worklist._in_scope(lead.host):   # spec: no effect enqueues an out-of-scope host (push OR pending)
                continue
            if lead.host == current_host:
                if worklist.push(lead):
                    out["spawned_here"] += 1
            else:
                pending.add(lead.host, [lead])
                out["spawned_pending"] += 1
    except Exception as exc:   # spec §6 — effects are never load-bearing
        print(f"strategist effects: apply failed ({exc}) — skipped")
    return out


def _host_of(url: str) -> str:
    try:
        return urlparse(url).netloc.split("@")[-1].split(":")[0]
    except Exception:
        return ""


def apply_wave_plan(plan, *, worklist, pending, current_host,
                    make_lead_fn=make_lead) -> dict:
    """Translate a director WavePlan into deterministic, scope-gated worklist effects.
    Reuses Worklist.reprioritize (boost/drop) and the scope-gated push/pending seam —
    identical safety to apply_theory_effects. Never raises (effects are never load-
    bearing); an out-of-scope spawn is silently refused by the push gate."""
    out = {"reprioritized": 0, "dropped": 0, "spawned_here": 0, "spawned_pending": 0}
    if not plan:
        return out
    try:
        boost = ""
        rep = [c for c in (plan.get("reprioritize") or []) if c]
        if rep:
            boost = rep[0]
        deepen = [c for c in (plan.get("deepen") or []) if c]
        if not boost and deepen:
            boost = deepen[0]
        out["dropped"] = worklist.reprioritize(
            boost_class=boost, drop_classes=plan.get("drop") or set())
        out["reprioritized"] = 1 if (boost or plan.get("drop")) else 0
        spawns = list(plan.get("spawn") or [])
        dl = plan.get("direct_lead")
        if isinstance(dl, dict) and dl.get("url"):
            spawns.append(dl)
        for nl in spawns:
            if not isinstance(nl, dict) or not nl.get("url"):
                continue
            # Scope must be enforced on the URL's real destination host, not the
            # director's claimed "host" field — Worklist.push scope-gates on
            # lead.host, so trusting a claimed host would let a plan entry with an
            # in-scope host field but an out-of-scope url slip past the gate.
            host = _host_of(nl["url"])
            lead = make_lead_fn(url=nl["url"], host=host, param=nl.get("param", ""),
                                vuln_class=nl.get("vuln_class", ""), case="pivot",
                                signal=True)
            if not worklist._in_scope(lead.host):
                continue                         # scope gate — out-of-scope refused
            if lead.host == current_host:
                if worklist.push(lead):
                    out["spawned_here"] += 1
            else:
                pending.add(lead.host, [lead])
                out["spawned_pending"] += 1
    except Exception as exc:
        print(f"director effects: apply failed ({exc}) — skipped")
    return out


def reorder_hosts(remaining, theory, *, score_fn, subdomain_state_fn):
    """Re-sort the not-yet-hunted host tail so hosts whose `suspected` contains the
    theory's focus_class rise (then by raw score_fn). Stable, deterministic; a no-op
    when there is no focus. Never raises — degrade to the input order."""
    if theory is None:
        return remaining
    focus = theory.boost_class().lower()
    if not focus:
        return remaining
    try:
        def _bonus(rec):
            st = subdomain_state_fn(rec["host"]) or {}
            classes = {str(s.get("vuln_class", "")).strip().lower()
                       for s in (st.get("suspected", []) or [])}
            return 1.0 if focus in classes else 0.0
        return sorted(remaining,
                      key=lambda rec: (_bonus(rec), score_fn(rec["host"])),
                      reverse=True)
    except Exception as exc:
        print(f"strategist effects: reorder_hosts failed ({exc}) — original order")
        return remaining
