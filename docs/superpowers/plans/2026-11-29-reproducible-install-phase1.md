# Reproducible Install — Phase 1 (tracked slim base recipe) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Make the base image reproducible from a tracked, slimmer recipe and have `install.sh` build it, so a clean clone can build base→arsenal.

**Architecture:** Promote the base build context out of gitignored `dependencies/audit-sources/tooling/bugbounty-docker/` into tracked `arsenal/docker/base/`; slim it (multi-stage Go build + SecLists sparse); rename the image `bugbounty-toolkit:latest` → `amaterasu-base:latest` (sets up Phase-2 GHCR naming); wire `install.sh` + arsenal `FROM` to it. Verify by rebuild + tool-presence; the operator runs a full eval next day as the regression net.

**Tech Stack:** Docker multi-stage, Kali rolling, Go (golang:1.25-bookworm builder), bash.

**Spec:** `docs/superpowers/specs/2026-11-29-reproducible-install-design.md`

## Global Constraints
- No multi-GB blobs committed to git (recipe only; images ship via GHCR in Phase 2).
- Keep every `|| true` guard on flaky Go installs (amass/SubOver) so one tool can't fail the whole build.
- SecLists sparse set = exactly `Discovery/DNS` + `Discovery/Web-Content` (the only referenced subpaths — verified 2026-11-29).
- `naabu` needs libpcap: `libpcap-dev` in the Go builder stage, `libpcap0.8` kept in the final image.
- Image rename `bugbounty-toolkit:latest` → `amaterasu-base:latest` must be reflected in every ref (arsenal `FROM`, install.sh, any test) — no dangling old name.
- Preserve all runtime behavior: same tool binaries present, same wordlist paths resolvable, iptables/chromium/canary layers from the arsenal image unchanged.

## Review Focus
- **A dropped Go tool** (multi-stage COPY misses a binary) → a hunt tool silently absent. Pinned by Task 3's tool-presence check over the full go-tool list.
- **naabu built without libpcap** → runtime error on SYN scan. Pinned by Task 3 running `naabu -version` in the built image.
- **SecLists sparse too narrow** → a scanner's wordlist path 404s. Pinned by Task 3 asserting the 3 referenced files exist in the image.
- **Stale `bugbounty-toolkit` ref** after rename → arsenal build can't find base. Pinned by Task 2's grep-for-old-name = 0.
- **kali-rolling drift** → a rebuild pulls different package versions. Mitigated by pinning the kali base by digest in Task 1 (recorded in the recipe).

---

### Task 1: Tracked slim base recipe

**Files:**
- Create: `arsenal/docker/base/Dockerfile` (slimmed, multi-stage)
- Create: `arsenal/docker/base/.zshrc`, `arsenal/docker/base/configs/subfinder-config.yaml` (copied from the old gitignored context)
- Create: `arsenal/docker/base/README.md` (one paragraph: what this builds, image tag `amaterasu-base:latest`, build cmd)
- Reference source (gitignored, do not edit): `dependencies/audit-sources/tooling/bugbounty-docker/Dockerfile`

**Interfaces:**
- Produces: image `amaterasu-base:latest` with the same tool set as today's `bugbounty-toolkit:latest`, built from a tracked context.

- [ ] **Step 1: Copy the non-Dockerfile assets** (`.zshrc`, `configs/`) from the old context into `arsenal/docker/base/` verbatim.
- [ ] **Step 2: Write the slimmed `arsenal/docker/base/Dockerfile`.** Structure:
  - Pin kali by digest: `FROM kalilinux/kali-rolling@sha256:<pin>` (resolve the current digest and record it).
  - Stage `FROM golang:1.25-bookworm AS gobuild`: `apt-get install -y --no-install-recommends git libpcap-dev`; `ENV GOBIN=/out`; all `go install` from the original (subfinder/httpx/katana/nuclei/dnsx/naabu/interactsh-client/chaos/waybackurls/anew/qsreplace/gf/ffuf/gobuster v3/dalfox/hakrawler/gau/subjack/SubOver/amass) keeping their `|| true` guards.
  - Final stage `FROM <pinned kali>`: the SAME apt tool-group RUNs as the original (unchanged), minus the standalone Go toolchain download; keep `libpcap`/runtime libs; `COPY --from=gobuild /out/ /usr/local/bin/`; pip + git-clone tools unchanged; **SecLists sparse** (`git clone --filter=blob:none --sparse … && git sparse-checkout set Discovery/DNS Discovery/Web-Content`); resolvers/altdns wordlists unchanged; zsh/oh-my-zsh + `.zshrc` + subfinder config unchanged; nuclei `-update-templates`. Drop the final `go clean -modcache` (no modcache in final anymore) and the `GOROOT/GOPATH/go` PATH entries.
- [ ] **Step 3: Build the base** — `docker build -t amaterasu-base:latest arsenal/docker/base/` (foreground enough to catch an early failure, then let it run). Expected: build succeeds.
- [ ] **Step 4: Commit** the recipe (not the image).
```bash
git add arsenal/docker/base/
git commit -m "feat(install): tracked slim base image recipe (amaterasu-base)"
```

### Task 2: Wire arsenal + install.sh to amaterasu-base

**Files:**
- Modify: `arsenal/docker/Dockerfile:27` (`FROM bugbounty-toolkit:latest` → `FROM amaterasu-base:latest`)
- Modify: `install.sh` (add a base pull-else-build step before the arsenal build; update the line-80 comment)
- Modify: any test asserting the old image name (grep first)

**Interfaces:**
- Consumes: `amaterasu-base:latest` from Task 1.
- Produces: an `install.sh` that, on a clean machine, obtains the base (pull `ghcr.io/lucasfrts/amaterasu-base:<tag>` if reachable — wired now, image pushed in Phase 2 — **else** `docker build arsenal/docker/base/`) then builds arsenal.

- [ ] **Step 1:** `grep -rn "bugbounty-toolkit" --include=*.py --include=*.sh --include=Dockerfile* --include=*.yml --include=*.yaml . | grep -v audit-sources` — list every ref to update.
- [ ] **Step 2:** Update arsenal `FROM` and each ref found to `amaterasu-base:latest`.
- [ ] **Step 3:** Add the base step to `install.sh`: try `docker pull ghcr.io/lucasfrts/amaterasu-base:latest` (|| true); if `amaterasu-base:latest` not present locally, `docker build -t amaterasu-base:latest arsenal/docker/base/`. Then the existing arsenal compose build.
- [ ] **Step 4:** Verify no stale ref: `grep -rn "bugbounty-toolkit" . | grep -v audit-sources | grep -v docs/` → expect 0.
- [ ] **Step 5:** Run the fast arsenal-config tests that touch image names: `python3 -m pytest arsenal/tests -k "doctor or proxy_env or egress" -q`. Expected: PASS.
- [ ] **Step 6: Commit.**
```bash
git add arsenal/docker/Dockerfile install.sh
git commit -m "feat(install): build/pull amaterasu-base in install.sh; retire bugbounty-toolkit name"
```

### Task 3: Rebuild arsenal on the slim base + verify + size report

**Files:**
- Modify: `docs/ops/2026-11-29-docker-disk-reclaim.md` (append the Phase-1 before/after image sizes + tool-presence result)

**Interfaces:**
- Consumes: `amaterasu-base:latest` (Task 1), updated arsenal Dockerfile (Task 2).

- [ ] **Step 1: Build arsenal on the new base** (background, ~20-40min): `docker compose -f arsenal/docker/docker-compose.yml build`.
- [ ] **Step 2: Tool-presence check** in `amaterasu-base:latest` — assert every go tool resolves and naabu/libpcap works:
```bash
docker run --rm amaterasu-base:latest sh -c 'for t in subfinder httpx katana nuclei dnsx naabu interactsh-client chaos waybackurls anew qsreplace gf ffuf gobuster dalfox hakrawler gau amass; do command -v $t >/dev/null || echo "MISSING $t"; done; naabu -version >/dev/null 2>&1 || echo "naabu BROKEN"'
```
Expected: no `MISSING`/`BROKEN` output.
- [ ] **Step 3: SecLists path check:** `docker run --rm amaterasu-base:latest sh -c 'for f in Discovery/DNS/subdomains-top1million-5000.txt Discovery/Web-Content/quickhits.txt Discovery/Web-Content/common.txt; do test -f /root/wordlists/SecLists/$f || echo "MISSING $f"; done'`. Expected: empty.
- [ ] **Step 4: Size report:** record `docker images amaterasu-base:latest amaterasu-arsenal:latest` sizes vs the pre-slim 15GB/16.5GB into the ops doc.
- [ ] **Step 5: Commit** the ops-doc update. (Full eval = operator runs next day; a dropped tool shows DEAD in the eval health report.)
```bash
git add docs/ops/2026-11-29-docker-disk-reclaim.md
git commit -m "docs(ops): Phase-1 slim rebuild results (sizes + tool-presence)"
```

## Self-review notes
- Spec coverage: Phase-1 items (promote base tracked, slim levers, install.sh builds base) → Tasks 1-3. Phases 2-3 (GHCR, RAG bundle) are out of this plan by design.
- No pytest-first TDD for the Dockerfile itself (can't cheaply unit-test a 40-min image build); verification is build-success + tool/path presence + next-day eval — stated explicitly, not hidden.
- Rename consistency: `amaterasu-base:latest` used in Tasks 1-3 and grep-pinned to 0 stale `bugbounty-toolkit` in Task 2 Step 4.
