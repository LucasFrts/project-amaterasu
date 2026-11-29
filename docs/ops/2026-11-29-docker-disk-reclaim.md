# Docker disk reclaim + image-slim tracking — 2026-11-29

Traceability record for a disk-cleanup + (proposed) arsenal image-slim pass.
Kept so that **if an eval breaks or impact drops after this date, we can check
whether a removed image / a slimmed Dockerfile is the cause.** Branch:
`chore/docker-slim-disk-reclaim`.

## Premise correction (important)

Initial diagnosis was **wrong**: assumed docker lived on `/` (46G, 6.9G free) and
that `/` was the benchmark disk blocker. It does not.

- `docker info` → **DockerRootDir = `/home/docker`** → on `/home` (`nvme0n1p8`,
  137G). The big partition. Docker was never on `/`.
- `/` (6.9G free) holds the system (`/usr`, `/var` non-docker, `/opt`) — unrelated
  to docker and **not** the benchmark constraint.
- Benchmark disk pressure is on `/home`, which after Stage 1 has **29G free** —
  enough for crAPI's multi-GB stack. The disk "emergency" is effectively resolved.

## Stage 1 — prune + remove dormant images (DONE)

Before: `/home` 19G free · docker images 30.84GB · build cache 17.28GB.
After:  `/home` **29G free** · docker images 21.72GB · build cache 0.

Commands run:
```bash
docker builder prune -af      # reclaimed only 126MB — the 17.28GB "cache" mostly
                              # overlaps arsenal/toolkit image layers (same blobs),
                              # so it was never 17GB of reclaimable disk
docker image prune -f         # dangling
docker container prune -f     # stopped
docker rmi \
  ghcr.io/usestrix/strix-sandbox:1.3.0 \              # 4.07GB — ZERO refs in repo (grep), 3mo old
  docker.elastic.co/elasticsearch/elasticsearch:9.5.5 \  # 1.63GB — eval target, re-pullable
  docker.elastic.co/kibana/kibana:9.5.5 \                # 1.59GB — eval target, re-pullable
  catthehacker/ubuntu:act-latest \                   # 1.63GB — local GH-Actions runner (dev tool)
  rhysd/actionlint:latest                            # 72MB  — CI linter (dev tool)
```

### Removed images — how to restore if needed
| image | why removed | restore |
|---|---|---|
| `strix-sandbox:1.3.0` | no code reference (`strix_bridge` doesn't use this sandbox image) | `docker pull ghcr.io/usestrix/strix-sandbox:1.3.0` |
| `elasticsearch:9.5.5` + `kibana:9.5.5` | only `targets/elastic-local/` eval, dormant | `cd targets/elastic-local && docker compose pull` |
| `catthehacker/ubuntu:act-latest`, `actionlint` | local CI tooling, not amaterasu runtime | `act` / `actionlint` re-pull on next use |

**None of these are on the hunt/eval hot path.** Elastic/Kibana re-pull only if the
`targets/elastic-local` benchmark is run again.

## Kept — amaterasu active (do NOT remove)

`amaterasu-arsenal:latest` (16.5GB, hunt container) · `bugbounty-toolkit:latest`
(15GB, build base — shares layers with arsenal, so deleting its tag frees ~0) ·
`bkimminich/juice-shop:v17.1.1` (eval) · `qmcgaw/gluetun` + `haproxy:2.9-alpine`
(egress mesh) · `golang:1.25/1.26-bookworm` (arsenal build stages).

## Not touched — other active projects (operator decides)

- **Images:** `elevator-workspace/checkout/checkout-cb` (checkout-cb 11 days old =
  active), likely-related `mysql:8.4`, `postgis`, `rabbitmq`, `meilisearch`,
  `traefik`, `composer`, `redis`, `node`.
- **Dangling volumes (7.4GB reclaimable on /home):** belong to other projects —
  `elevadores-infra_*`, `dot-group*`, `clubmap_db-data`, `dev-tool_*`,
  `act-toolcache` — may hold wanted DB data. NOT pruned. `docker volume prune`
  only after per-volume operator OK.

## Stage 2 — arsenal image slim (PROPOSED, not done)

Deferred pending decision: with `/home` now at 29G free, the disk pressure that
motivated this is gone, and a rebuild is 20-40 min + risks dropping a tool (exactly
the eval-impact correlation risk we are tracking). Documented here so it can be done
deliberately later, not rushed.

Levers (edit `dependencies/audit-sources/tooling/bugbounty-docker/Dockerfile`):
1. **Multi-stage Go** — move all `go install` into a `FROM golang AS gobuild`
   stage, `COPY --from=gobuild /root/go/bin/* /usr/local/bin/`. Today GOROOT
   (~800MB) + the full go modcache (several GB) stay in the final image because
   `go clean -modcache` runs in a LATER layer (whiteout only; data persists).
   The arsenal Dockerfile already uses this pattern for gowitness/leaklens/byp4xx
   — extend to subfinder/httpx/katana/nuclei/ffuf/dalfox/etc. Est −3–5GB.
2. **SecLists sparse** — only 3 files are referenced (`arsenal/tools.yaml`:
   `Discovery/DNS/subdomains-top1million-5000.txt`,
   `Discovery/Web-Content/{quickhits,common}.txt`) out of ~2.5GB. Sparse-checkout
   those dirs or `git clone --filter=blob:none`. Est −2GB.
3. **Drop build toolchain from final** — `build-essential/gcc/g++/ruby-dev/
   python3-dev/*-dev` headers aren't needed at runtime (verify no runtime compile
   first). Est −1–2GB.

Est outcome: base 15→~8GB, arsenal 16.5→~10GB. Validate after with a same-SHA eval
A/B (impact-rate + cost) before trusting — a dropped tool would show as a DEAD
subsystem in the health report.

## Stage 3 — cap build cache (daemon.json) — LOW VALUE, deferred

`/etc/docker/daemon.json` `builder.gc.defaultKeepStorage: "5GB"`. Deferred because
(a) needs root + `systemctl restart docker`, (b) the 17GB "cache" was only 126MB of
real reclaimable disk (it overlaps live image layers), so capping it buys little and
could slow rebuilds by evicting reusable layers.

## Phase 1 slim rebuild — RESULTS (2026-11-29)

| image | before | after | delta |
|---|---|---|---|
| base (`amaterasu-base`) | 15GB | **5.51GB** | −63% |
| arsenal (`amaterasu-arsenal`) | 16.5GB | **6.43GB** | −61% |

- **Tool presence verified** — base: all 18 Go tools (subfinder…amass) + `naabu -version` OK (libpcap linked); SecLists sparse paths present (subdomains-top1million-5000, quickhits, common). arsenal layer: leaklens, byp4xx, gowitness, jwt_tool, dnsreaper, linkfinder, fuxploider, cloud_enum, xsstrike, arjun, chrome wrapper, msfconsole, nuclei — none MISSING.
- **byp4xx upstream drift fixed** — lobuhi/byp4xx PR #33 (2026-11-20) broke the single-file `go build .` (net/http unused + wg/verbose redeclared); any rebuild after that date failed. Pinned to parent commit `b337580` (commit 5ff26c1). This was pre-existing fragility, unrelated to the slim work — it would have broken any arsenal rebuild today.
- **Regression net:** operator runs a full eval next day; a dropped tool surfaces as DEAD in the eval health report.
- Non-fatal build warning seen and ignored: `error: uninstall-no-record-file` from a `pip install --ignore-installed` (does not fail the build; image is complete).
