# Agentic Swarm S2 — Skill-slim → agent-card + RAG Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development or superpowers:executing-plans. Checkbox steps.

**Goal:** Stop injecting prompt-bloated skills; keep the knowledge in the KB and let operators pull the relevant slice via RAG — thin agent context, retained knowledge, gated on retrievability.

**Architecture:** Skills are ALREADY fully ingested + class-tagged in the vector index (`rag/ingest.py`, verified). So S2 is: (1) a RAG-retrieval reachability test that gates any prompt cut; (2) expose `source="arsenal"` to the model in the MCP tool docstring so operators actually pull skill chunks; (3) author thin per-class agent-cards and shrink the inline head-cut toward card size. NO re-ingest. The snippet cap was separately tuned on main (`7fca774` rag fit-to-cap) — reconcile, do not re-tune blindly.

**Spec:** `docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md` §5, §11c Q7.

## Global Constraints

- Relocation, not deletion: a skill's content must be retrievable from `rag_search(source="arsenal", impact=<class>)` BEFORE its inline bulk is cut. (§5)
- No re-ingest — the index already holds full bodies with `source=arsenal` + `vc_<class>`. (§11c Q7)
- Reconcile the snippet cap with main's `7fca774` rather than re-tuning. (peer coordination)

## Review Focus

- **A class whose skill is NOT retrievable:** the reachability test must FAIL (red), blocking the cut for that class. → Task 1.
- **Operator cannot discover `source="arsenal"`:** fixed by Task 2 (docstring).
- **Card too thin to act:** a cut class with no useful RAG pull would starve the operator — the reachability test is the floor. → Task 1 gates Task 3.

---

### Task 1: RAG-retrieval reachability test

**Files:**
- Create: `agent/tests/test_rag_class_reachability.py`
- (Possibly) Create: `rag/reachability.py` — a helper `class_is_retrievable(vuln_class, *, store, embedder, k=8) -> bool`.

**Interfaces:**
- `class_is_retrievable(vuln_class, *, store, embedder, k=8) -> bool` — runs `rag_query` with `source="arsenal"`, `impact=vuln_class`, asserts ≥1 hit whose `doc_id`/`title` maps to that class's skill dir (`personas.skill_dir_for`).

- [ ] Step 1: Write the test — iterate the emittable classes (`personas.emittable_classes()`) that have a specialist skill (`skill_dir_for` not None); assert `class_is_retrievable` is True for each. Mark classes with no skill `xfail`/skip.
- [ ] Step 2: Run → expect FAIL/ERROR (helper missing) or reveal non-retrievable classes.
- [ ] Step 3: Implement `rag/reachability.py` helper over the existing `rag.query` path.
- [ ] Step 4: Run → PASS (or an explicit list of non-retrievable classes to fix by re-tagging in `rag/tag.py`, not re-ingest).
- [ ] Step 5: Commit.

### Task 2: Expose `source="arsenal"` in the MCP docstring

**Files:** Modify `rag/mcp_server.py:84-87` (the `rag_search` docstring) to document `source` values including `"arsenal"` (skills), plus `"bbd"`/`"watchstack"`.
**Test:** extend `rag/tests` — assert the tool schema/docstring advertises `arsenal`.
- [ ] TDD: failing test → docstring edit → pass → commit.

### Task 3: Thin agent-cards + shrink inline injection (gated by Task 1)

**Files:** Modify `agent/personas.py` (`load_skill` head-cut / `build_context`) + per-class card content under `skills/<class>/` or a new `agent/cards/`.
- [ ] Only after Task 1 is green for a class: author its thin card, reduce its inline budget, keep `rag_search` for depth. Re-run the reachability test as the gate. Commit per small batch.

## Notes
- Do Tasks 1 + 2 first (small, safe, high-value — they make RAG pulls actually usable). Task 3 is the larger, class-by-class authoring effort, gated by Task 1 and coordinated with main's rag changes.
