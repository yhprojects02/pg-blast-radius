from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.analyzer import LOCK_CONFLICTS, LOCK_MODES, PRESET_MIGRATIONS, analyze_migration
from app.db import AuditRepository

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

repo = AuditRepository()


@asynccontextmanager
async def lifespan(_: FastAPI):
    repo.init_schema()
    yield


app = FastAPI(
    title="PG Blast Radius",
    description="PostgreSQL Migration Lock-Queue & Blast-Radius Simulator",
    version="1.0.0",
    lifespan=lifespan,
)


class AnalyzeRequest(BaseModel):
    title: str = Field(default="Untitled migration", min_length=1, max_length=120)
    sql: str = Field(..., min_length=3, max_length=30000)
    long_query_sec: float = Field(default=4.5, ge=0.5, le=9.0)
    qps: int = Field(default=60, ge=5, le=1000)
    persist: bool = Field(default=True)


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "storage_mode": repo.mode,
    }


@app.get("/api/presets")
def get_presets() -> dict[str, Any]:
    return {"presets": PRESET_MIGRATIONS}


@app.get("/api/lock-matrix")
def get_lock_matrix() -> dict[str, Any]:
    return {
        "modes": LOCK_MODES,
        "conflicts": {mode: sorted(list(c)) for mode, c in LOCK_CONFLICTS.items()},
    }


@app.post("/api/analyze")
def post_analyze(payload: AnalyzeRequest) -> dict[str, Any]:
    try:
        analysis = analyze_migration(
            payload.sql,
            long_query_sec=payload.long_query_sec,
            qps=payload.qps,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    saved = None
    if payload.persist:
        saved = repo.save_audit(payload.title.strip(), analysis)

    return {
        "audit": saved,
        "analysis": analysis,
    }


@app.get("/api/audits")
def get_audits(limit: int = 12) -> dict[str, Any]:
    safe_limit = max(1, min(limit, 50))
    return {
        "storage_mode": repo.mode,
        "audits": repo.list_audits(limit=safe_limit),
    }


@app.get("/api/catalog")
def get_catalog() -> dict[str, Any]:
    return repo.get_catalog_stats()


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")
