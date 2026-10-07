---
name: amaterasu-pipeline
description: Run the amaterasu hunt pipeline as a background job and monitor/steer it via status, state.json, directives, and report.md.
---

# Running + monitoring the amaterasu pipeline

## Launch (background)

For a full autonomous hunt, run detached and monitor:

```
amaterasu_run(apex="<apex>", scope=["*.example.com"], background=true)
```

This returns a pid + log path immediately. Then poll `amaterasu_status` — do
NOT block on it. You can also use raw bash with `run_in_background: true`:

```bash
cd /home/lucas/projects/bug-bounty
python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir>
```

## Cheap surface map (no LLM hunt)

```
amaterasu_run(apex="<apex>", scope=[...], phases="recon,fingerprint,triage")
```

## Monitor (read-only)

`amaterasu_status(apex)` returns a 5-key snapshot — act in this order:

1. `unvalidated_candidates > 0` — flag first: candidates never got a validate
   pass. Re-run with `phases="validate,report"`.
2. `cap_gaps` non-empty — suspected classes that lost the per-host top-N slice.
   Promote one with a directive (below), then `phases="hunt,validate,report"`.
3. `core_done` true and `internal_pending > 0` — offer `--tier internal` /
   `--tier all` to finish the internal sweep.
4. Otherwise (`core_done` true, no cap_gaps, internal_pending 0,
   unvalidated 0) — the apex is fully worked. Report findings + `report.md`.

## Steer (between runs)

Append a directive to `targets/<apex>/directives.jsonl` to promote a capped
class into the top-N hunt slice:

```bash
python3 -c "from pathlib import Path; from amaterasu.agent import directives as D; D.append_directive(Path('targets/<apex>'), {'seed_host':'<host>','vuln_class':'<class>'})"
```

`--max-hunts` alone does NOT close a `cap_gap` (the class is sliced off before
the budget check).

## Finish

`amaterasu_report(apex)` reads the generated submission report. Report the
confirmed findings and the `report.md` path every time.
