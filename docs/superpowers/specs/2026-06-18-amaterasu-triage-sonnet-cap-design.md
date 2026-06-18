# Triage sonnet cap on high-host-count runs

## Problem

The triage phase (`orchestrator.py:154-166`) calls `triage_mod.run_triage(...,
model=pick("triage"))` for every host that has a fingerprint. `pick("triage")`
resolves to `MODEL_MID` (sonnet 4.6) for all hosts, unconditionally. On a
wide-scope program with many subdomains this burns the sonnet budget fast,
even though most hosts carry weak or no deterministic signal.

## Design

**New constant** (`agent/config.py`): `TRIAGE_SONNET_CAP = 10`.

**Scoring (no new LLM calls):** for each host entering the triage loop (i.e.
already filtered to those with a fingerprint), compute
`score = max(s["confidence"] for s in triage_mod.deterministic_signals(fp))`,
defaulting to `0` if no signals. This reuses the deterministic tech-signal
computation that `run_triage` already performs internally — no extra cost,
just done once up front in the orchestrator to drive model selection.

**Selection:** sort eligible hosts by `score` descending. The top
`TRIAGE_SONNET_CAP` hosts get `model=MODEL_MID` (sonnet); the rest get
`model=MODEL_CHEAP` (haiku). If the eligible count is `<= TRIAGE_SONNET_CAP`,
every host gets sonnet — current behavior is preserved unchanged for small
runs.

**Override priority unchanged:** the global `--model` CLI override (the
`pick()` closure's `model` param in `run()`) still forces one model on every
phase, including triage, regardless of the cap. The cap only acts when no
global override is set.

## Implementation sketch

In `orchestrator.py`, replace the triage loop:

```python
if "triage" in phases:
    apex.set_phase("triage")
    eligible = [sub for sub in apex.state["subdomains"]
                if apex.subdomain(sub["host"]).state.get("fingerprint")]

    def _score(sub):
        fp = apex.subdomain(sub["host"]).state.get("fingerprint", {})
        det = triage_mod.deterministic_signals(fp)
        return max((s.get("confidence", 0) for s in det), default=0)

    ranked = sorted(eligible, key=_score, reverse=True)
    sonnet_hosts = {s["host"] for s in ranked[:TRIAGE_SONNET_CAP]}

    for sub in apex.state["subdomains"]:
        sd = apex.subdomain(sub["host"])
        if not sd.state.get("fingerprint"):
            continue
        triage_model = pick("triage") if model else (
            MODEL_MID if sub["host"] in sonnet_hosts else MODEL_CHEAP)
        suspected = triage_mod.run_triage(sub["host"], sd.state.get("fingerprint", {}),
                                          in_scope=in_scope, provider=provider,
                                          model=triage_model)
        sd.set_suspected(suspected)
        print(f"triage {sub['host']}: model={triage_model} suspected="
              f"{[(s['vuln_class'], s['confidence']) for s in suspected]}")
```

Note: `deterministic_signals(fp)` is computed twice per host in the worst
case (once for scoring, once inside `run_triage`) — both are pure/cheap
(`tech_signals(fp)`, no I/O), so this is not worth caching/threading through.

## Testing

- Unit test in `agent/tests/test_triage.py` (or orchestrator test): build a
  fake apex with >10 fingerprinted subdomains with varying deterministic
  signal confidences, run the triage phase with a `FakeProvider`, assert the
  top-10 by confidence got `MODEL_MID` and the rest got `MODEL_CHEAP`.
- Edge case: exactly `TRIAGE_SONNET_CAP` or fewer hosts — all sonnet.
- Edge case: `--model` override set — every host uses the override model,
  cap logic skipped.

## Out of scope

- No new CLI flag — cap is a fixed constant per [[amaterasu-per-phase-models-senior-consult-design]]'s
  pattern of config-driven model selection.
- No change to `hunt`/`validate`/`report` phase model selection.
