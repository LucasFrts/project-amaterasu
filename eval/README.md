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
katana, ffuf, gau, subfinder) on the host PATH. Juice Shop stays on
`127.0.0.1:3000`. The pipeline reaches it via `--target-base http://localhost:3000`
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

## Caveats (v1)
- Reduced phase set: `recon,fingerprint,triage,hunt`, `--burp off`.
- `--egress off` alone suffices for localhost — loopback targets are exempt from
  the bare-IP refusal (safe because localhost traffic never leaves the host).
- Add `auth_hunt`/`replay` + auth-gated challenges once v1 scores nonzero.
