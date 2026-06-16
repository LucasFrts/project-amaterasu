# amaterasu Arsenal — Materialized Skills (A2)

Turns the A1 capability manifest into a unified, retrieval-ready skill corpus.

## Build

    python3 -m amaterasu.arsenal.extract        # refresh raw_inventory.json (prereq)
    python3 -m amaterasu.arsenal.materialize     # manifest -> amaterasu/arsenal/skills/
    python3 -m amaterasu.rag.build ingest        # index skills into C (alongside writeups+CVEs)

`materialize` writes one `<id>/SKILL.md` per non-drop capability (the canonical
source body + enriched frontmatter) and `<id>/sources/<member>.md` for each
*distinct* merge_from member. Byte-identical bodies are deduped (kept once,
provenance preserved in the `sources:` frontmatter). `drop` capabilities are
skipped. Re-running is idempotent (each capability dir is rewritten cleanly).

## Retrieve

    python3 -m amaterasu.rag.build query "blind ssrf to file read" --source arsenal --k 8

Arsenal skills share C's single Chroma collection, so the default query spans
writeups + CVEs + skills, impact-ranked; `--source arsenal` filters to skills.
Each skill carries the manifest's curated `impact_tier`, so high-impact
capabilities (RCE, enterprise-appliance) rank above low-impact ones.

## Context-safety

Retrieval is chunked + top-k — the agent pulls a handful of snippets per query,
so per-task context stays a fixed small budget regardless of corpus size. Skills
are not auto-loaded; nothing enters context until `rag_search` retrieves it.

The `skills/` corpus is a committed generated artifact (rebuild with
`materialize`). `raw_inventory.json` and `chroma/` stay gitignored.
