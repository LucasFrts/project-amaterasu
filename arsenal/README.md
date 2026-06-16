# amaterasu Arsenal — Audit & Manifest (A1)

Curates the workspace's hacking assets (4 skill libraries + tooling + scripts +
data) into one impact-first capability manifest for the amaterasu agent.

## Build the raw inventory

    python3 -m amaterasu.arsenal.extract     # -> amaterasu/arsenal/raw_inventory.json

Walks every source (cbb, bughunter, claude-red, bug-reaper, data, tooling,
scripts), parses each asset's metadata, infers vuln-class via the shared C tag
dictionary. Generated file; gitignored; rebuildable.

## The manifest

`amaterasu/arsenal/manifest.yaml` clusters the raw assets into ~40-60 canonical
capabilities. Each cluster records one decision — `adopt` / `merge` / `rewrite`
/ `drop` — a canonical source pick, an impact tier, and a one-line rationale.
Selection is impact-first: favor firepower (runnable tooling/PoC, CVE-aware,
demonstrable/RCE impact) and agility (specialized, lean). This is the curated
deliverable A2/A3/A4 consume.

## Validate

    python3 -m amaterasu.arsenal.audit          # schema + orphans + coverage gaps
    python3 -m amaterasu.arsenal.audit --strict # also fail on any high-impact gap

Audit checks: every capability is well-formed; every raw asset belongs to a
cluster (no orphans); high-impact vuln classes (rce, ssrf, sqli, auth-bypass,
idor, ssti, deserialization, command-injection) have an adopted source.

Read-only over the source libraries; nothing here modifies them.
