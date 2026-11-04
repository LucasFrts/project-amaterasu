# amaterasu eval harness

Black-box benchmark: runs the real pipeline against OWASP Juice Shop and scores
detect→exploit→report + token cost. Juice Shop's `/api/Challenges` `solved` flags
are the exploit-stage ground truth.

## Tier A — CI wiring gate (free, deterministic)
    python3 -m pytest eval/tests

## Tier B — real benchmark (real DeepSeek, ~cents)
    make eval          # from the eval/ dir
    # or, from the repo PARENT dir:
    python3 -m amaterasu.eval.run_eval juice-shop --sha <pipeline-sha>

Prereqs: docker, a DeepSeek key in `.env`, and the recon tools (httpx, nuclei,
katana, ffuf, gau, subfinder) on the host PATH. Juice Shop is published on
`127.0.0.1:3000` by default; `--target-base http://127.0.0.1:3003` moves it to any
other loopback port (useful when :3000 is already taken) and feeds all three
consumers at once — the compose port publish, the orchestrator's own
`--target-base`, and the eval-user auth seeding — so they can never disagree. The
host stays loopback-only by assertion: auth seeding registers real credentials
over live HTTP, and a non-loopback base would fire those at a real target from the
bare host IP. The pipeline reaches the target via `--target-base`
(recon/fingerprint/hunt target that exact origin instead of `https://<host>`), and
loopback targets run on the **host** (not the arsenal container) — safe because
loopback never leaves the host. The source clone + manifest are read out-of-band by
the oracle (black-box wall, asserted at runtime). Scorecards land in `eval/results/`.

### Payload-forge ablation

Run the benchmark twice, changing only the flag:

```bash
python3 -m amaterasu.eval.run_eval juice-shop --sha <sha>                    # forge on (default)
python3 -m amaterasu.eval.run_eval juice-shop --sha <sha> --payload-forge off  # baseline
```

Acceptance criterion for the forge: injection/XSS **candidates** above the
`--payload-forge off` baseline at comparable cost. Compare `payload_forge` events
(cache-hit rate, `n_rejected`) and per-scenario confirmation rate by reading the
run's `events.jsonl`.

### Swarm-feature ablation (S2/S4/S5 validation)

The agentic-swarm features ship behind flags/defaults-off; validate each with a
**same-sha A/B** (run baseline + arm back-to-back; only the flag changes), then
compare impact-rate (oracle `solved` flags) and cost from each run's scorecard:

```bash
SHA=$(git rev-parse --short HEAD)
python3 -m amaterasu.eval.run_eval juice-shop --sha $SHA                       # baseline (all off)
python3 -m amaterasu.eval.run_eval juice-shop --sha $SHA --verify on           # S4 lever2 adversarial verify
python3 -m amaterasu.eval.run_eval juice-shop --sha $SHA --senior-provider claude-code  # S4 lever1 senior=Opus
python3 -m amaterasu.eval.run_eval juice-shop --sha $SHA --thin-skills on       # S2 thin cards + RAG
```

Acceptance per arm: impact-rate at least matches baseline at **lower or equal
cost** (thin-skills: fewer hunt prompt tokens, same impact; verify: fewer
false-positive promotions; senior=Opus: more `blocked` leads resolved). The arm
only becomes a default once an A/B shows the win — until then it stays opt-in.
**S5** class-weight rebalance is always-on code, so validate it by comparing a
same-sha run before vs after the S5 commit (XSS/business-logic impact up,
sqli/idor/info-disc budget-share down) — not by a flag.

### Subsystem health report

Every measured run also writes `eval/results/<date>-juice-shop-health.md`, which
grades each pipeline subsystem from `events.jsonl` alone:

| status | meaning |
|---|---|
| `FIRED` | emitted evidence of real work |
| `DEAD` | **alarm** — its input existed and it produced nothing |
| `SKIPPED` | disabled for this run, upstream never fired, or the run never reached it |
| `ERROR` | emitted an `error` counter |
| `NOT_WIRED` | unreachable from the autonomous loop by design (`capabilities`) |

The scorecard says how well the run scored; the health report says whether each
subsystem actually ran. A merge that turns one into a no-op moves the score
without ever naming a culprit — `DEAD` names it. The runner prints
`SUBSYSTEM ALARM: …` when anything grades DEAD/ERROR. A report failure never
fails a measured run.

Grade any past run directly:

```bash
python3 -c "from amaterasu.agent.telemetry import parse_events; \
from amaterasu.eval.health_report import grade, render_health_md; from pathlib import Path; \
print(render_health_md(grade(parse_events(Path('targets/<apex>/events.jsonl')))))"
```

## Caveats
- The default run uses the **full canonical phase set** (`agent/config.py:PHASES`,
  derived via `",".join(config.PHASES)` — never a hand-maintained literal, so this
  harness can't silently drop a newly-added phase the way it did for `battery`
  until 2026-10-20), with `--burp off` and `auth_hunt`/replay live (AuthContexts
  are seeded over HTTP before every run — see `_seed_auth_contexts`).
- `--egress off` alone suffices for localhost — loopback targets are exempt from
  the bare-IP refusal (safe because localhost traffic never leaves the host).
