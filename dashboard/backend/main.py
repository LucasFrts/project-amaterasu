"""FastAPI app for the amaterasu hunt dashboard. Reads state.json/events.jsonl
directly — no database. Localhost-only, no auth (single local operator)."""
from __future__ import annotations

import asyncio
import json as _json
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from amaterasu.agent.config import TARGETS_DIR
from amaterasu.dashboard.backend import reader


def create_app(targets_dir: Path = TARGETS_DIR) -> FastAPI:
    app = FastAPI(title="amaterasu dashboard")
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                       allow_methods=["GET"], allow_headers=["*"])

    @app.get("/api/targets")
    def get_targets():
        return reader.list_targets(targets_dir)

    @app.get("/api/targets/{apex}")
    def get_target(apex: str):
        target = reader.get_target(targets_dir, apex)
        if target is None:
            raise HTTPException(status_code=404, detail="apex not found")
        return target

    @app.get("/api/targets/{apex}/events")
    def get_events(apex: str, since: str | None = None, type: str | None = None):
        return reader.get_events(targets_dir, apex, since=since, type=type)

    @app.websocket("/api/targets/{apex}/stream")
    async def stream_events(websocket: WebSocket, apex: str):
        await websocket.accept()
        events_path = targets_dir / apex / "events.jsonl"
        last_size = events_path.stat().st_size if events_path.exists() else 0
        try:
            while True:
                await asyncio.sleep(1.0)
                if not events_path.exists():
                    continue
                size = events_path.stat().st_size
                if size <= last_size:
                    continue
                with events_path.open("r", encoding="utf-8") as f:
                    f.seek(last_size)
                    new_lines = f.read()
                last_size = size
                for line in new_lines.splitlines():
                    if line.strip():
                        await websocket.send_json(_json.loads(line))
        except WebSocketDisconnect:
            return

    return app


app = create_app()
