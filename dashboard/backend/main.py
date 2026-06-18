"""FastAPI app for the amaterasu hunt dashboard. Reads state.json/events.jsonl
directly — no database. Localhost-only, no auth (single local operator)."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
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

    return app


app = create_app()
