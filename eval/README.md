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

Prereqs: docker, a DeepSeek key in `.env`. Juice Shop is published on host port 80
(`127.0.0.1:80`) so the pipeline reaches it as bare `http://localhost` (it probes
default ports, not 3000). If host port 80 is taken or privileged in your
environment, free it before `make eval`. The source clone + manifest are read
out-of-band by the oracle (black-box wall, asserted at runtime). Scorecards land
in `eval/results/`.

## Caveats (v1)
- Reduced phase set: `recon,fingerprint,triage,hunt`, `--burp off`.
- `--egress off` alone suffices for localhost — loopback targets are exempt from
  the bare-IP refusal (safe because localhost traffic never leaves the host).
- Add `auth_hunt`/`replay` + auth-gated challenges once v1 scores nonzero.
