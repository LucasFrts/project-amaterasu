"""The impact-first phase machine + CLI. All external deps are injectable."""
from __future__ import annotations

import argparse
from pathlib import Path

from amaterasu.agent import analyst as analyst_mod
from amaterasu.agent import recon as recon_mod
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.config import DEFAULT_MODEL, MAX_HUNTS, TARGETS_DIR
from amaterasu.agent.dispatch import run_agent
from amaterasu.agent.rank import rank_surface
from amaterasu.agent.scope_gate import ScopeGate, scope_audit


def _hunt_body(item: dict, intel: list[dict]) -> str:
    return (f"Hunt {item.get('vuln_class')} at {item.get('url')} "
            f"(param={item.get('param')}). Intel: {intel}. "
            "Return a JSON array of candidate findings, each with "
            "vuln_class, url, poc, proof_note.")


def _validate_body(cand: dict) -> str:
    return (f"Validate this candidate against the 7-Question Gate: {cand}. "
            "Re-test flaky signals. Return JSON "
            '{"confirmed": bool, "severity": str, "poc": str}.')


def _url_host(url: str) -> str:
    parts = url.split("/")
    return parts[2] if len(parts) > 2 else ""


def run(apex_host: str, *, in_scope: list[str], out_scope: list[str] | None = None,
        base: Path = TARGETS_DIR, provider, runner_fn, query_fn,
        seed_surface: list[dict] | None = None, model: str = DEFAULT_MODEL,
        max_hunts: int = MAX_HUNTS) -> Apex:
    gate = ScopeGate(in_scope, out_scope or [])
    apex = Apex(Path(base) / apex_host)
    apex.state["scope"] = {"in": in_scope, "out": out_scope or []}
    apex.set_phase("recon")

    # recon: discover in-scope subdomains
    for host in recon_mod.discover(apex_host, gate, runner_fn=runner_fn):
        apex.add_subdomain(host, live=True, tech=[])

    hunts = 0
    for sub in apex.state["subdomains"]:
        sd = apex.subdomain(sub["host"])
        if seed_surface:
            sd.add_surface([s for s in seed_surface
                            if (s.get("host") or _url_host(s["url"])) == sub["host"]])
        apex.set_phase("rank")
        for item in rank_surface(sd.state["surface"]):
            key = f"{item['url']}|{item.get('param','')}|{item.get('vuln_class','')}"
            if sd.is_tested(key) or hunts >= max_hunts:
                continue
            # analyst (deterministic RAG)
            apex.set_phase("analyst")
            for intel in analyst_mod.analyze(
                    f"{item.get('vuln_class','')} {' '.join(sub.get('tech', []))}".strip(),
                    query_fn=query_fn):
                apex.add_intel(intel)
            # hunt (LLM)
            apex.set_phase("hunt")
            hunts += 1
            sd.mark_tested(key)
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider, model=model)
            for cand in (hres["data"] or []):
                sd.add_candidate(cand)
                # validate (LLM) + scope audit (code)
                apex.set_phase("validate")
                vres = run_agent("validate", _validate_body(cand), in_scope,
                                 provider=provider, model=model)
                vdata = vres["data"] or {}
                touched_out = scope_audit(cand.get("poc", "") + " " + str(vdata.get("poc", "")), gate)
                if vdata.get("confirmed") and not touched_out:
                    sd.confirm({"vuln_class": cand.get("vuln_class"),
                                "severity": vdata.get("severity", "unknown"),
                                "poc": vdata.get("poc") or cand.get("poc"),
                                "evidence": ""})
        sd.save()

    apex.rollup()
    apex.set_phase("report")
    rres = run_agent("report", f"Write a report for: {apex.state['confirmed']}", in_scope,
                     provider=provider, model=model)
    (apex.dir / "report.md").write_text(
        (rres["raw"] or "# amaterasu report\n\nNo confirmed findings.\n"), encoding="utf-8")
    apex.save()
    return apex


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="amaterasu.agent.orchestrator",
                                description="amaterasu impact-first hunt orchestrator.")
    p.add_argument("apex")
    p.add_argument("--scope", required=True, help="program dir / file with in-scope patterns")
    p.add_argument("--max-hunts", type=int, default=MAX_HUNTS)
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--mock", action="store_true")
    args = p.parse_args(argv)

    in_scope = _read_scope(args.scope)
    if args.mock:
        from amaterasu.agent.provider import FakeProvider
        provider, runner_fn, query_fn = FakeProvider([]), (lambda t, x: _Empty()), (lambda t: [])
    else:
        from amaterasu.agent.provider import ClaudeCodeProvider
        from amaterasu.arsenal.runner import run_tool
        from amaterasu.rag.embed import Embedder
        from amaterasu.rag.query import query as rag_query
        from amaterasu.rag.store import Store
        provider = ClaudeCodeProvider()
        emb, store = Embedder(), Store()
        runner_fn = lambda tool, target: run_tool(tool, target, scope_file=args.scope)
        query_fn = lambda text: rag_query(text, embedder=emb, store=store)

    apex = run(args.apex, in_scope=in_scope, base=TARGETS_DIR, provider=provider,
               runner_fn=runner_fn, query_fn=query_fn, max_hunts=args.max_hunts,
               model=args.model)
    print(f"phase={apex.state['phase']} confirmed={len(apex.state['confirmed'])} "
          f"-> {apex.dir}")
    return 0


class _Empty:
    stdout = ""


def _read_scope(scope) -> list[str]:
    p = Path(scope)
    if p.is_dir():
        p = p / "program.txt"
    if not p.exists():
        return []
    return [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


if __name__ == "__main__":
    import sys
    sys.exit(main())
