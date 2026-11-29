# amaterasu-base image recipe

Tracked, slimmed base image (`amaterasu-base:latest`) that the arsenal image is
built `FROM`. Successor of the gitignored
`dependencies/audit-sources/tooling/bugbounty-docker` base.

## Build
```bash
docker build -t amaterasu-base:latest arsenal/docker/base/
```
`install.sh` does this automatically (pull from GHCR if available, else build here).

## What changed vs the old base
- All Go tools built in a `gobuild` stage; only the binaries are copied into the
  final image (no Go toolchain, no module cache in the shipped image).
- SecLists sparse-checkout: only `Discovery/DNS` + `Discovery/Web-Content` (the
  subtrees referenced by `arsenal/tools.yaml`). Extend the `sparse-checkout set`
  line if a new wordlist path is added.
- `kalilinux/kali-rolling` pinned by index digest for reproducible rebuilds.

See `docs/superpowers/specs/2026-11-29-reproducible-install-design.md`.
