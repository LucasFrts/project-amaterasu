"""RunContext: the run-id primitive the pipeline lacks today. A run-id is a
deterministic, resumable label so RunMemory can reset per fresh run while a
resumed run keeps its working memory. Persisted in <apex>/runs.json."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent.config import RUN_MEMORY_DIRNAME, TARGET_MEMORY_DIRNAME


def _load_runs(path: Path) -> dict:
    if not path.exists():
        return {"counter": 0, "current": None}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError
        return {"counter": int(data.get("counter", 0)),
                "current": data.get("current")}
    except (json.JSONDecodeError, OSError, ValueError, TypeError):
        return {"counter": 0, "current": None}   # corrupt marker → start fresh


class RunContext:
    def __init__(self, apex_dir: Path, run_id: str):
        self.apex_dir = Path(apex_dir)
        self.run_id = run_id
        self.run_memory_dir = self.apex_dir / run_id / RUN_MEMORY_DIRNAME
        self.target_memory_dir = self.apex_dir / TARGET_MEMORY_DIRNAME

    @classmethod
    def begin(cls, apex_dir: Path, *, resume: bool = False) -> "RunContext":
        apex_dir = Path(apex_dir)
        marker = apex_dir / "runs.json"
        runs = _load_runs(marker)
        if resume and runs["current"]:
            return cls(apex_dir, runs["current"])
        counter = runs["counter"] + 1
        run_id = f"run-{counter:04d}"
        apex_dir.mkdir(parents=True, exist_ok=True)
        tmp = marker.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({"counter": counter, "current": run_id}),
                       encoding="utf-8")
        tmp.replace(marker)
        return cls(apex_dir, run_id)
