"""Tailing event datasource for the cockpit TUI.

Pure, injectable data layer over a live hunt's append-only `events.jsonl`.
No UI concerns here — see `agent/tui/` later tasks for rendering.

Mirrors the seek-by-size trick in `dashboard/backend/main.py`'s
`stream_events`: open in binary mode, seek to the last known byte offset,
read the tail, and only advance past complete (newline-terminated) lines so
a line the writer is still appending is never silently dropped or
half-parsed.
"""
from __future__ import annotations

import json
from pathlib import Path


def read_new_lines(path: Path, last_size: int) -> tuple[list[str], int]:
    """Return complete newline-terminated lines added after `last_size`.

    Returns `([], last_size)` if the file is missing, empty, or has shrunk
    below `last_size` (e.g. truncated/rotated out from under us). Seeks by
    byte size — never re-reads from byte 0 on a normal poll. The returned
    `new_size` excludes any trailing partial line not yet terminated by
    `\\n`, so the next call picks back up mid-line once it completes.
    """
    if not path.exists():
        return [], last_size

    size = path.stat().st_size
    if size <= last_size:
        return [], last_size

    with path.open("rb") as f:
        f.seek(last_size)
        chunk = f.read()

    if chunk.endswith(b"\n"):
        complete_chunk = chunk
    else:
        last_newline = chunk.rfind(b"\n")
        if last_newline == -1:
            # No complete line yet at all.
            return [], last_size
        complete_chunk = chunk[: last_newline + 1]

    new_size = last_size + len(complete_chunk)
    # Split on the literal JSONL delimiter only (b"\n"), never
    # str.splitlines(), which also treats \r, \v, \f etc. as separators and
    # would mis-split a JSON value containing a bare \r.
    decoded = complete_chunk.decode("utf-8")
    parts = decoded.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    return lines, new_size


def find_last_session_start_offset(path: Path) -> int:
    """Byte offset of the start of the last `session_start` line.

    `0` if the file is missing or no line parses with `type == "session_start"`.
    Scans line byte-offsets once, in a single forward pass.
    """
    if not path.exists():
        return 0

    last_offset = 0
    found = False
    offset = 0
    with path.open("rb") as f:
        for raw_line in f:
            line_start = offset
            offset += len(raw_line)
            try:
                event = json.loads(raw_line.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if isinstance(event, dict) and event.get("type") == "session_start":
                last_offset = line_start
                found = True

    return last_offset if found else 0


class EventSource:
    """Tails `events.jsonl`, yielding newly appended events on each `poll()`."""

    def __init__(self, path: Path, *, from_session_start: bool = True) -> None:
        self.path = Path(path)
        self._from_session_start = from_session_start
        if from_session_start:
            self._last_size = find_last_session_start_offset(self.path)
        else:
            self._last_size = 0

    def poll(self) -> list[dict]:
        """Return parsed events appended since the last poll.

        Lines that fail `json.loads` are silently skipped.
        """
        lines, new_size = read_new_lines(self.path, self._last_size)
        self._last_size = new_size

        events: list[dict] = []
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                events.append(json.loads(stripped))
            except json.JSONDecodeError:
                continue
        return events

    def reset_full(self) -> None:
        """Rewind so the next `poll()` re-reads the whole file from byte 0."""
        self._last_size = 0

    def load_state(self, apex_dir: Path) -> dict:
        """Read `<apex_dir>/state.json`. `{}` if absent or unreadable."""
        state_path = Path(apex_dir) / "state.json"
        try:
            return json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def load_host_states(self, apex_dir: Path) -> list[dict]:
        """Read each subdomain's per-host `state.json`, if present.

        Host names come from the apex `state.json`'s `subdomains` list. Per
        the real schema used throughout the codebase (e.g.
        `agent/orchestrator.py`, `agent/blackboard.py`), each entry is a
        dict with a `"host"` key; a bare hostname string is also accepted
        defensively. Any other shape is skipped. Any failure yields `[]`
        rather than raising.
        """
        apex_state = self.load_state(apex_dir)
        subdomains = apex_state.get("subdomains")
        if not isinstance(subdomains, list):
            return []

        host_states: list[dict] = []
        for entry in subdomains:
            if isinstance(entry, dict):
                host = entry.get("host")
            elif isinstance(entry, str):
                host = entry
            else:
                host = None
            if not host:
                continue
            host_state_path = Path(apex_dir) / host / "state.json"
            try:
                host_states.append(
                    json.loads(host_state_path.read_text(encoding="utf-8"))
                )
            except (OSError, ValueError):
                continue
        return host_states
