"""CLI for building/querying the amaterasu RAG index."""
from __future__ import annotations

import argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="amaterasu.rag.build",
        description="Build and query the amaterasu RAG index.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ing = sub.add_parser("ingest", help="Chunk+tag+embed+store both corpora.")
    p_ing.add_argument("--limit", type=int, default=None)

    p_re = sub.add_parser("reindex", help="Drop the collection, then full ingest.")
    p_re.add_argument("--limit", type=int, default=None)

    sub.add_parser("tag-only", help="Re-run tagger, write tags:[] back to .md (no embed).") \
       .add_argument("--limit", type=int, default=None)

    p_q = sub.add_parser("query", help="Debug query (same path as MCP rag_search).")
    p_q.add_argument("text")
    p_q.add_argument("--k", type=int, default=8)
    p_q.add_argument("--impact", default=None)
    p_q.add_argument("--severity", default=None)
    p_q.add_argument("--min-year", dest="min_year", type=int, default=None)
    p_q.add_argument("--source", default=None)

    p_b = sub.add_parser("bundle",
                         help="Package the scraped corpora (+optional index) into a versioned bundle.")
    p_b.add_argument("--out", default=None)
    p_b.add_argument("--with-index", action="store_true",
                     help="also include the prebuilt chroma index (fast path; version-fragile).")

    p_f = sub.add_parser("fetch",
                         help="Download+verify the corpora bundle from the manifest, then (optionally) ingest.")
    p_f.add_argument("--manifest", default=None)
    p_f.add_argument("--ingest", action="store_true", help="run ingest after extract.")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)

    # Heavy imports are deferred so `--help` and parser tests stay light.
    if args.command == "tag-only":
        from amaterasu.rag.ingest import tag_only
        n = tag_only(limit=args.limit)
        print(f"Re-tagged {n} docs (frontmatter tags: updated).")
        return

    if args.command == "bundle":
        from amaterasu.rag import bundle as _b
        out = args.out or str(_b.MANIFEST_PATH.parent / "corpus-bundle.tar.gz")
        m = _b.build_bundle(out, include_index=args.with_index)
        _b.write_manifest(m)
        print(f"bundle: {out}\nsha256: {m['sha256']}  bytes: {m['bytes']}")
        print("next: upload as a GitHub Release asset, set `asset_url` in "
              "rag/bundle.manifest.json, commit.")
        return

    if args.command == "fetch":
        from amaterasu.rag import bundle as _b
        mani = _b.load_manifest(args.manifest) if args.manifest else _b.load_manifest()
        root = _b.fetch_bundle(mani)
        print(f"corpora extracted under {root}")
        if args.ingest:
            from amaterasu.rag.embed import Embedder
            from amaterasu.rag.ingest import ingest_corpus
            from amaterasu.rag.store import Store
            n = ingest_corpus(Embedder(), Store())
            print(f"ingested {n} chunks.")
        else:
            print("next: python3 -m amaterasu.rag.build ingest")
        return

    from amaterasu.rag.embed import Embedder
    from amaterasu.rag.store import Store

    if args.command in ("ingest", "reindex"):
        from amaterasu.rag.ingest import ingest_corpus
        store = Store()
        if args.command == "reindex":
            store.reset()
        n = ingest_corpus(Embedder(), store, limit=args.limit)
        print(f"Ingested {n} chunks. Index: {store.stats()['chunks']} total.")
        if args.limit is None:        # only a COMPLETE ingest yields a valid manifest
            from amaterasu.rag.manifest import write_corpus_manifest, write_manifest
            write_manifest()
            write_corpus_manifest()
        return

    if args.command == "query":
        from amaterasu.rag.query import query
        hits = query(args.text, k=args.k, impact=args.impact,
                     severity=args.severity, min_year=args.min_year,
                     source=args.source, embedder=Embedder(), store=Store())
        for h in hits:
            print(f"[{h.score:.3f}] t{h.impact_tier} {h.source} {h.ref}")
            print(f"    {h.title}  {h.vuln_class}")
            print(f"    {h.snippet[:160].strip()}...")


if __name__ == "__main__":
    main()
