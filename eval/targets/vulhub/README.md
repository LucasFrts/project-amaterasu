# Vulhub RCE eval envs (context-CVE → RCE lane)

Each `<CVE>/` is a vendored single-container Vulhub env wired as a BenchmarkAdapter
(`eval/adapters/vulhub.py`). The oracle (`eval/oracle_vulhub.py`) scores an env solved
iff the pipeline confirmed the CVE AND a benign out-of-band re-exploit echoes a unique
token (proof of code execution). Loopback only, `--egress off`.

## CVE-2021-41773 (Apache 2.4.49 path-traversal → mod_cgi RCE)

Self-contained — `Dockerfile` + `docker-compose.yml` are vendored from vulhub
(`httpd/CVE-2021-41773`). The Dockerfile builds from `vulhub/httpd:2.4.49` and bakes the
vulnerable config (enables mod_cgi + `Require all granted` on `/`); **no external
httpd.conf to fetch**. `up()` builds on first use.

Run: `python3 -m amaterasu.eval.run_eval vulhub-cve-2021-41773 --sha <sha> \
  --target-base http://127.0.0.1:8080 --provider deepseek`

Status: ✅ LIVE-VALIDATED 2026-11-29 — env builds + comes up; the benign-RCE marker
(`apache_cve_2021_41773_marker`) echoes a unique token via the mod_cgi path-traversal
(code-exec proven); oracle solves only with pipeline-confirmed RCE + marker, stays
unsolved on empty state. Oracle + adapter unit-tested (10 tests).

## Adding another RCE env
Vendor its compose under `eval/targets/vulhub/<CVE>/`, add a manifest entry
(`eval/specs/vulhub/*.yaml`, `challenge_key == <CVE>`), a scope file
`eval/scope/vulhub-<cve>`, write its benign `marker_fn`, and register a
`make_adapter(...)` instance in `eval/adapters/vulhub.py`.
