"""FastAPI app for the amaterasu hunt dashboard. Reads state.json/events.jsonl
directly — no database. Localhost-only, no auth (single local operator)."""
from __future__ import annotations

import asyncio
import json as _json
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

from amaterasu.agent import credentials as credentials_mod
from amaterasu.agent import directives as directives_mod
from amaterasu.agent.config import TARGETS_DIR
from amaterasu.dashboard.backend import reader


def create_app(targets_dir: Path = TARGETS_DIR) -> FastAPI:
    app = FastAPI(title="amaterasu dashboard")
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                       allow_methods=["GET", "POST", "PUT"], allow_headers=["*"])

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

    @app.get("/api/targets/{apex}/graph")
    def get_graph(apex: str):
        g = reader.get_graph(targets_dir, apex)
        if g is None:
            raise HTTPException(status_code=404, detail="apex not found")
        return g

    @app.get("/api/targets/{apex}/consults")
    def get_consults(apex: str):
        return reader.parse_consults(targets_dir, apex)

    @app.get("/api/targets/{apex}/copilot")
    def get_copilot(apex: str):
        return reader.parse_copilot(targets_dir, apex)

    @app.get("/api/targets/{apex}/copilot/control")
    def get_copilot_control(apex: str):
        _apex_dir_safe(apex)
        return reader.read_copilot_control(targets_dir, apex)

    @app.put("/api/targets/{apex}/copilot/control")
    def put_copilot_control(apex: str, body: dict):
        from amaterasu.agent import copilot_control as ctl
        apex_dir = _apex_dir_safe(apex)
        try:
            return ctl.set_holder(apex_dir, body.get("holder"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/targets/{apex}/evidence/{ref:path}", response_class=PlainTextResponse)
    def get_evidence(apex: str, ref: str):
        """Serve a tool_run evidence file (e.g. evidence/tool_5.txt) so the Logs
        tab can show the exact command + stdout/stderr behind a result_ref.
        Path-traversal-safe: the resolved path must stay under the apex dir."""
        apex_dir = (targets_dir / apex).resolve()
        target = (apex_dir / ref).resolve()
        if apex_dir not in target.parents and target != apex_dir:
            raise HTTPException(status_code=403, detail="path escapes apex dir")
        if not target.is_file():
            raise HTTPException(status_code=404, detail="evidence not found")
        return target.read_text(encoding="utf-8", errors="replace")

    def _apex_dir_safe(apex: str) -> Path:
        apex_dir = (targets_dir / apex).resolve()
        if targets_dir.resolve() not in apex_dir.parents:
            raise HTTPException(status_code=403, detail="path escapes targets dir")
        return apex_dir

    @app.get("/api/targets/{apex}/credentials")
    def get_credentials(apex: str):
        return credentials_mod.load(_apex_dir_safe(apex))

    @app.put("/api/targets/{apex}/credentials")
    def put_credentials(apex: str, body: dict):
        apex_dir = _apex_dir_safe(apex)
        store = credentials_mod.normalize(body)
        problems = credentials_mod.validate(store)
        if problems:
            raise HTTPException(status_code=400, detail=problems)
        credentials_mod.save(apex_dir, store)
        return store

    @app.post("/api/targets/{apex}/directives")
    def post_directive(apex: str, body: dict):
        apex_dir = targets_dir / apex
        if not (apex_dir / "state.json").exists():
            raise HTTPException(status_code=404, detail="apex not found")
        try:
            return directives_mod.append_directive(apex_dir, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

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
                    chunk = f.read()
                # Only advance past complete (newline-terminated) lines. A
                # partial trailing line (the writer is mid-append) is left
                # for the next poll, once the write completes, so no event
                # is silently lost.
                if chunk.endswith("\n"):
                    complete_chunk = chunk
                else:
                    last_newline = chunk.rfind("\n")
                    if last_newline == -1:
                        # No complete line yet at all.
                        continue
                    complete_chunk = chunk[: last_newline + 1]
                last_size += len(complete_chunk.encode("utf-8"))
                for line in complete_chunk.splitlines():
                    if not line.strip():
                        continue
                    try:
                        event = _json.loads(line)
                    except _json.JSONDecodeError:
                        continue
                    await websocket.send_json(event)
        except WebSocketDisconnect:
            return

    return app


app = create_app()
