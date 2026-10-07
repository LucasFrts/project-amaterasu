"""CLI-path facade over amaterasu's existing capability surface.

The DeepSeek Harness (dsh) has no MCP client (verified against its Host
Services), so this module is the CLI counterpart of the `capabilities` MCP
server: a stable JSON CLI that dsh's shell/subprocess tools can call. It is a
THIN ROUTER over code that already exists and already enforces
scope/RoE/fail-closed — it adds no safety logic of its own and it never
widens, narrows, or defaults a scope value.

Every subcommand prints exactly one JSON object to stdout and exits 0 on
success; on error it prints {"error": "..."} and exits 1.

Subcommands:
  list       list_capabilities()               (read-only)
  skill      load_skill()                      (read-only knowledge)
  rag        RAG retrieval                     (read-only)
  arsenal    railed arsenal (arsenal_mcp_server._run)   (scope-gated)
  status     compute_status() / find_last_active_apex() (read-only)
  report     read targets/<apex>/report.md     (read-only, bounded)
  run        orchestrator full_hunt / --phases (foreground or --spawn)

`cwd` independence: the module computes `_PKG.parent` (the import root) and
runs the orchestrator there, so it works regardless of the caller's cwd.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from amaterasu.agent.config import _PKG, SKILL_BUDGET_CHARS, TARGETS_DIR

_PIPELINE_OUTPUT_CAP_CHARS = 6000
_REPORT_CAP_CHARS = 16000
_SNIPPET_CAP_CHARS = 400


def _emit(obj: dict) -> None:
    print(json.dumps(obj))


def _fail(message: str) -> int:
    print(json.dumps({"error": message}))
    return 1


def _write_scope_dir(scope_json: str) -> Path:
    """Turn a JSON array of scope patterns into a temp dir holding program.txt."""
    try:
        lines = json.loads(scope_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid --scope-json: {exc}") from exc
    if not isinstance(lines, list) or not lines:
        raise ValueError("--scope-json must be a non-empty JSON array of patterns")
    d = Path(tempfile.mkdtemp(prefix="dsh_scope_"))
    (d / "program.txt").write_text("\n".join(str(x) for x in lines) + "\n",
                                   encoding="utf-8")
    return d


def _write_scope_file(scope_json: str) -> Path:
    """Turn a JSON array of scope patterns into a temp file (for the arsenal rail)."""
    try:
        lines = json.loads(scope_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid --scope-json: {exc}") from exc
    if not isinstance(lines, list) or not lines:
        raise ValueError("--scope-json must be a non-empty JSON array of patterns")
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
    f.write("\n".join(str(x) for x in lines) + "\n")
    f.close()
    return Path(f.name)


def _cap(text: str, cap_chars: int) -> str:
    text = text or ""
    if len(text) <= cap_chars:
        return text
    return text[:cap_chars] + f"\n…[{len(text) - cap_chars} chars truncated]…"


# ── subcommands ──────────────────────────────────────────────────────────────

def cmd_list(args) -> int:
    from amaterasu.agent.capabilities import list_capabilities
    caps = list_capabilities(kind=args.kind, vuln_class=args.vuln_class)
    _emit({"capabilities": [asdict(c) for c in caps]})
    return 0


def cmd_skill(args) -> int:
    from amaterasu.agent.personas import load_skill
    content = load_skill(args.name, budget=SKILL_BUDGET_CHARS)
    if not content:
        return _fail(f"unknown skill {args.name!r}")
    _emit({"name": args.name, "content": content})
    return 0


def cmd_rag(args) -> int:
    from amaterasu.rag.embed import Embedder
    from amaterasu.rag.query import query
    from amaterasu.rag.store import Store
    hits = query(args.text, k=args.k, source=args.source,
                 embedder=Embedder(), store=Store())
    _emit({"hits": [{
        "title": h.title, "source": h.source, "ref": h.ref,
        "severity": h.severity, "impact_tier": h.impact_tier,
        "vuln_class": h.vuln_class, "heading": h.heading,
        "snippet": _cap(h.snippet, _SNIPPET_CAP_CHARS), "score": round(h.score, 3),
    } for h in hits]})
    return 0


def cmd_arsenal(args) -> int:
    from amaterasu.agent.mcp import arsenal_mcp_server as ams
    if args.tool not in ams.EXPOSED:
        return _fail(f"arsenal tool {args.tool!r} not in the curated 14-tool surface")
    if not args.scope_json:
        return _fail("arsenal refuses to run without --scope-json (fail-closed)")
    scope_file = _write_scope_file(args.scope_json)
    try:
        extra = json.loads(args.args_json)
        if not isinstance(extra, list):
            return _fail("--args-json must be a JSON array of strings")
        os.environ["AMATERASU_SCOPE_FILE"] = str(scope_file)
        res = ams._run(args.tool, args.target, [str(x) for x in extra],
                       justification=args.justification or "")
    finally:
        try:
            scope_file.unlink()
        except OSError:
            pass
    _emit(res)
    return 0


def _apex_dir(apex: str, out_dir: Path) -> Path:
    from amaterasu.agent.orchestrator import resolve_apex_dir
    name = resolve_apex_dir(apex, base=out_dir)
    return out_dir / name


def cmd_status(args) -> int:
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.orchestrator import compute_status, find_last_active_apex
    out_dir = Path(args.out_dir)
    apex = args.apex
    if not apex:
        apex = find_last_active_apex(base=out_dir)
        if apex is None:
            _emit({"apex": None, "status": None, "note":
                   "no apex with pending work under " + str(out_dir)})
            return 0
    apex_dir = _apex_dir(apex, out_dir)
    a = Apex(apex_dir)
    status = compute_status(a)
    report_path = apex_dir / "report.md"
    # leaf fields only: never dump raw state.json into the result.
    _emit({
        "apex": apex_dir.name,
        "phase": a.state.get("phase"),
        "status": status,
        "confirmed": len(a.state.get("confirmed", [])),
        "subdomains": len(a.state.get("subdomains", [])),
        "report_exists": report_path.exists(),
        "report_path": str(report_path),
    })
    return 0


def cmd_report(args) -> int:
    from amaterasu.agent.orchestrator import resolve_apex_dir
    out_dir = Path(args.out_dir)
    apex_dir = out_dir / resolve_apex_dir(args.apex, base=out_dir)
    report_path = apex_dir / "report.md"
    if not report_path.exists():
        return _fail(f"no report.md under {apex_dir}")
    _emit({"apex": apex_dir.name, "report": _cap(
        report_path.read_text(encoding="utf-8"), _REPORT_CAP_CHARS)})
    return 0


def cmd_cost(args) -> int:
    from amaterasu.agent.cost_report import analyze_run
    from amaterasu.agent.orchestrator import resolve_apex_dir
    from amaterasu.agent.telemetry import parse_events
    out_dir = Path(args.out_dir)
    apex_dir = out_dir / resolve_apex_dir(args.apex, base=out_dir)
    events_file = apex_dir / "events.jsonl"
    if not events_file.exists():
        return _fail(f"no events.jsonl under {apex_dir}")
    report = analyze_run(parse_events(events_file))
    # Bound the potentially-unbounded lists before they reach the caller.
    report["loop_incidents"] = report["loop_incidents"][:20]
    report["capped_mid_investigation"] = report["capped_mid_investigation"][:20]
    report["top_calls"] = [{
        "phase": e.get("phase"), "host": e.get("host"),
        "model": (e.get("detail") or {}).get("model"),
        "cost_usd": (e.get("detail") or {}).get("cost_usd"),
        "input_tokens": (e.get("detail") or {}).get("input_tokens"),
        "output_tokens": (e.get("detail") or {}).get("output_tokens"),
        "num_turns": (e.get("detail") or {}).get("num_turns"),
    } for e in report["top_calls"]]
    _emit({"apex": apex_dir.name, "cost": report})
    return 0


def cmd_directive(args) -> int:
    from amaterasu.agent.directives import append_directive
    from amaterasu.agent.orchestrator import resolve_apex_dir
    out_dir = Path(args.out_dir)
    apex_dir = out_dir / resolve_apex_dir(args.apex, base=out_dir)
    rec = append_directive(apex_dir, {"seed_host": args.seed_host,
                                      "vuln_class": args.vuln_class,
                                      "hint": args.hint})
    _emit({"apex": apex_dir.name, "directive": rec})
    return 0


def _pipeline_cmd(args, scope_dir: Path) -> list[str]:
    cmd = ["python3", "-m", "amaterasu.agent.orchestrator", args.apex,
           "--scope", str(scope_dir)]
    if args.phases:
        cmd += ["--phases", args.phases]
    if args.provider:
        cmd += ["--provider", args.provider]
    if args.model:
        cmd += ["--model", args.model]
    if args.egress:
        cmd += ["--egress", args.egress]
    if args.tier:
        cmd += ["--tier", args.tier]
    if args.max_hunts is not None:
        cmd += ["--max-hunts", str(args.max_hunts)]
    if args.mock:
        cmd += ["--mock"]
    # "everything on" passthrough: hybrid provider, deep crawl, payload forge,
    # recon-strategist, auth-hunt transport, burp mode, compaction.
    if getattr(args, "recon_strategist", False):
        cmd += ["--recon-strategist"]
    if getattr(args, "payload_forge", None):
        cmd += ["--payload-forge", args.payload_forge]
    if getattr(args, "crawl", False):
        cmd += ["--crawl"]
    if getattr(args, "auth_transport", None):
        cmd += ["--auth-transport", args.auth_transport]
    if getattr(args, "burp", None):
        cmd += ["--burp", args.burp]
    if getattr(args, "compact_hunt", False):
        cmd += ["--compact-hunt"]
    cmd += ["--out-dir", str(Path(args.out_dir).resolve())]
    return cmd


def cmd_run(args) -> int:
    import shutil
    if not args.scope_json:
        return _fail("run refuses to start without --scope-json (fail-closed)")
    scope_dir = _write_scope_dir(args.scope_json)
    try:
        cmd = _pipeline_cmd(args, scope_dir)
        if args.spawn:
            out_dir = Path(args.out_dir)
            apex_dir = out_dir / args.apex
            apex_dir.mkdir(parents=True, exist_ok=True)
            log_path = apex_dir / "dsh_pipeline.log"
            with open(log_path, "ab") as log:
                proc = subprocess.Popen(
                    cmd, cwd=_PKG.parent, stdout=log, stderr=subprocess.STDOUT,
                    start_new_session=True)
            _emit({"spawned": True, "pid": proc.pid, "apex": args.apex,
                   "log": str(log_path)})
            return 0
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace",
                                  cwd=_PKG.parent, timeout=args.timeout_s)
        except subprocess.TimeoutExpired:
            return _fail(f"pipeline timed out after {args.timeout_s}s")
        _emit({"returncode": proc.returncode,
               "stdout": _cap(proc.stdout, _PIPELINE_OUTPUT_CAP_CHARS),
               "stderr": _cap(proc.stderr, _PIPELINE_OUTPUT_CAP_CHARS)})
        return 0
    finally:
        shutil.rmtree(scope_dir, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="amaterasu.dsh_bridge",
                                description="JSON CLI facade over amaterasu's "
                                            "capability surface (dsh CLI path).")
    sub = p.add_subparsers(dest="command", required=True)

    pc = sub.add_parser("list", help="list_capabilities()")
    pc.add_argument("--kind", choices=["arsenal_tool", "skill", "persona", "pipeline"])
    pc.add_argument("--vuln-class")
    pc.set_defaults(fn=cmd_list)

    ps = sub.add_parser("skill", help="load a hunt skill by name")
    ps.add_argument("name")
    ps.set_defaults(fn=cmd_skill)

    pr = sub.add_parser("rag", help="RAG retrieval")
    pr.add_argument("text")
    pr.add_argument("--k", type=int, default=8)
    pr.add_argument("--source", default=None)
    pr.set_defaults(fn=cmd_rag)

    pa = sub.add_parser("arsenal", help="railed arsenal run (curated 14 tools)")
    pa.add_argument("tool")
    pa.add_argument("target")
    pa.add_argument("--scope-json", default=None)
    pa.add_argument("--args-json", default="[]")
    pa.add_argument("--justification", default=None)
    pa.set_defaults(fn=cmd_arsenal)

    pst = sub.add_parser("status", help="compute_status() for an apex")
    pst.add_argument("apex", nargs="?")
    pst.add_argument("--out-dir", default=str(TARGETS_DIR))
    pst.set_defaults(fn=cmd_status)

    prep = sub.add_parser("report", help="read targets/<apex>/report.md")
    prep.add_argument("apex")
    prep.add_argument("--out-dir", default=str(TARGETS_DIR))
    prep.set_defaults(fn=cmd_report)

    pco = sub.add_parser("cost", help="cost/tool/loop telemetry for an apex")
    pco.add_argument("apex")
    pco.add_argument("--out-dir", default=str(TARGETS_DIR))
    pco.set_defaults(fn=cmd_cost)

    pdir = sub.add_parser("directive", help="append a steering directive (promote a capped class)")
    pdir.add_argument("apex")
    pdir.add_argument("--seed-host", required=True)
    pdir.add_argument("--vuln-class", required=True)
    pdir.add_argument("--hint", default=None)
    pdir.add_argument("--out-dir", default=str(TARGETS_DIR))
    pdir.set_defaults(fn=cmd_directive)

    prun = sub.add_parser("run", help="orchestrator full_hunt / --phases")
    prun.add_argument("apex")
    prun.add_argument("--scope-json", default=None)
    prun.add_argument("--phases", default=None)
    prun.add_argument("--provider", default=None)
    prun.add_argument("--model", default=None)
    prun.add_argument("--egress", default=None)
    prun.add_argument("--tier", default=None)
    prun.add_argument("--max-hunts", type=int, default=None)
    prun.add_argument("--mock", action="store_true")
    prun.add_argument("--recon-strategist", action="store_true")
    prun.add_argument("--payload-forge", choices=["on", "off"], default=None)
    prun.add_argument("--crawl", action="store_true")
    prun.add_argument("--auth-transport", choices=["browser", "raw"], default=None)
    prun.add_argument("--burp", choices=["auto", "require", "off"], default=None)
    prun.add_argument("--compact-hunt", action="store_true")
    prun.add_argument("--out-dir", default=str(TARGETS_DIR))
    prun.add_argument("--timeout-s", type=int, default=3600)
    prun.add_argument("--spawn", action="store_true")
    prun.set_defaults(fn=cmd_run)

    return p


def _dispatch_json() -> int:
    """Dispatch from a single JSON object on stdin (injection-safe caller path).

    The dsh plugin builds one JSON request and pipes it here, so no user/model
    string ever passes through shell quoting. Shape mirrors the argparse
    subcommands: {"command": "list|skill|rag|arsenal|status|report|run", ...}.
    """
    try:
        req = json.loads(sys.stdin.read())
    except json.JSONDecodeError as exc:
        return _fail(f"invalid JSON on stdin: {exc}")
    if not isinstance(req, dict):
        return _fail("stdin JSON must be an object")
    cmd = req.get("command")
    a = argparse.Namespace()
    a.out_dir = str(req.get("out_dir") or TARGETS_DIR)
    a.scope_json = json.dumps(req["scope"]) if req.get("scope") else None
    a.args_json = json.dumps(req["args"]) if isinstance(req.get("args"), list) else "[]"
    if cmd == "list":
        a.kind = req.get("kind"); a.vuln_class = req.get("vuln_class"); a.fn = cmd_list
    elif cmd == "skill":
        a.name = req.get("name"); a.fn = cmd_skill
    elif cmd == "rag":
        a.text = req.get("text"); a.k = req.get("k", 8); a.source = req.get("source")
        a.fn = cmd_rag
    elif cmd == "arsenal":
        a.tool = req.get("tool"); a.target = req.get("target")
        a.justification = req.get("justification"); a.fn = cmd_arsenal
    elif cmd == "status":
        a.apex = req.get("apex"); a.fn = cmd_status
    elif cmd == "report":
        a.apex = req.get("apex"); a.fn = cmd_report
    elif cmd == "cost":
        a.apex = req.get("apex"); a.fn = cmd_cost
    elif cmd == "directive":
        a.apex = req.get("apex"); a.seed_host = req.get("seed_host")
        a.vuln_class = req.get("vuln_class"); a.hint = req.get("hint"); a.fn = cmd_directive
    elif cmd == "run":
        a.apex = req.get("apex"); a.phases = req.get("phases")
        a.provider = req.get("provider"); a.model = req.get("model")
        a.egress = req.get("egress"); a.tier = req.get("tier")
        a.max_hunts = req.get("max_hunts"); a.mock = bool(req.get("mock"))
        a.recon_strategist = bool(req.get("recon_strategist"))
        a.payload_forge = req.get("payload_forge")
        a.crawl = bool(req.get("crawl"))
        a.auth_transport = req.get("auth_transport")
        a.burp = req.get("burp")
        a.compact_hunt = bool(req.get("compact_hunt"))
        a.timeout_s = req.get("timeout_s", 3600); a.spawn = bool(req.get("spawn"))
        a.fn = cmd_run
    else:
        return _fail(f"unknown command {cmd!r}")
    return a.fn(a)


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    try:
        if argv == ["--stdin-json"]:
            return _dispatch_json()
        args = build_parser().parse_args(argv)
        return args.fn(args)
    except Exception as exc:  # noqa: BLE001 — a CLI facade must never traceback
        return _fail(f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
