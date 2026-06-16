# amaterasu Arsenal — Tool Runner (A3)

Runs the curated offensive arsenal inside an extended Kali container, behind a
deterministic scope gate.

## Build + run the image

    # 1) base (once), from tooling/bugbounty-docker:
    docker build -t bugbounty-toolkit:latest tooling/bugbounty-docker/
    # 2) amaterasu overlay (XSStrike + Metasploit) + run with /workspace mount + caps:
    docker compose -f amaterasu/arsenal/docker/docker-compose.yml up -d

`runner doctor` / `runner run` call `ensure_container()` which brings this up
automatically if it's down.

## Registry

`tools.yaml` is the curated catalog (~35 tools). Each entry has when_to_use /
what_for / avoid_when / safety. Rebuild the candidate pool with
`python3 -m amaterasu.arsenal.candidates` (writes tool-candidates.json with
keep/drop rationale); the curated tools.yaml is hand-authored from it.

## Run

    python3 -m amaterasu.arsenal.runner list                 # catalog
    python3 -m amaterasu.arsenal.runner doctor               # container + tool health
    python3 -m amaterasu.arsenal.runner run nuclei --target https://x.in-scope.com --scope <program-dir>
    python3 -m amaterasu.arsenal.runner run sqlmap --target <url> --scope <dir> --confirm
    python3 -m amaterasu.arsenal.runner run subfinder --target example.com --allow "example.com,*.example.com"

Every run is scope-checked first (reuses cbb `scope_checker.py`, fail-closed: no
scope file = denied). `safety: active|exploit` tools also require `--confirm`.
Nothing executes against a target without `scope_ok`.

## Tool cards in C

    python3 -m amaterasu.arsenal.tool_cards     # render cards
    python3 -m amaterasu.rag.build ingest       # index as source="tool"
    python3 -m amaterasu.rag.build query "confirm SSRF" --source tool

`rag_search` co-returns the technique writeup + the tool to run it (when/why/whether).

Out of scope (A4): browser-use, Burp/Caido/HackerOne MCP clients, bughunter/engine.
