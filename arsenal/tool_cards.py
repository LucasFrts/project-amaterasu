"""Render registry tools into C-ingestable tool cards."""
from __future__ import annotations

from amaterasu.arsenal.config import TOOL_CARDS_DIR
from amaterasu.arsenal.registry import load_registry

# Recon/discovery roles rank lower than scanners; exploit ranks highest (tier 0).
_RECON_CATS = {"recon", "probe", "crawl", "osint", "param", "filter", "scope", "js"}


def card_tier(tool: dict) -> int:
    """Impact tier for rag_search ranking (spec §12): exploit 0, scanner 2, recon 3."""
    if tool.get("safety") == "exploit":
        return 0
    if tool.get("category", "") in _RECON_CATS:
        return 3
    return 2


def render_card(tool: dict) -> str:
    name = tool["name"]
    tier = card_tier(tool)
    front = [
        "---",
        f"name: {name}",
        f"doc_id: tool-{name}",
        f"category: {tool.get('category', '')}",
        f"safety: {tool.get('safety', '')}",
        f"scope_required: {bool(tool.get('scope_required', True))}",
        f"impact_tier: {tier}",
        "tags: []",
        "---",
        "",
        f"{name} — {tool.get('category', '')} tool.",
        "",
        f"**When to use:** {tool.get('when_to_use', '')}",
        f"**What for:** {tool.get('what_for', '')}",
        f"**Avoid when:** {tool.get('avoid_when', '')}",
        f"**Invoke:** `{tool.get('invoke', '')}`",
        "",
    ]
    return "\n".join(front)


def generate(out_dir=TOOL_CARDS_DIR) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    n = 0
    for tool in load_registry():
        (out_dir / f"{tool['name']}.md").write_text(render_card(tool), encoding="utf-8")
        n += 1
    print(f"Wrote {n} tool cards -> {out_dir}")
    return n


def main() -> None:
    generate()


if __name__ == "__main__":
    main()
