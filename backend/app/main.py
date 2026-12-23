"""PhishGuard FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncGenerator

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.cache import CacheService
from app.config import settings
from app.db import DatabaseService
from app.schemas import HealthResponse, HistoryItem, ScanReport, ScanRequest, StatsResponse
from app.services.analyzer import UrlAnalyzerService
from app.services.ml_model import MlClassifierService
from app.services.url_utils import InvalidUrlError

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
)
logger = logging.getLogger("phishguard")

cache_service = CacheService(redis_url=settings.redis_url, default_ttl=settings.cache_ttl_seconds)
db_service = DatabaseService(db_path=settings.sqlite_db_path)
ml_service = MlClassifierService(model_path=settings.model_path)
analyzer_service = UrlAnalyzerService(cache=cache_service, db=db_service, ml=ml_service)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    await cache_service.connect()
    await db_service.init()
    ml_service.load()
    logger.info("%s v%s ready", settings.app_name, settings.app_version)
    yield
    await cache_service.close()
    await db_service.close()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Smart Phishing & Malicious URL Analyzer combining Cybersecurity Heuristics, AI/ML, and Async Orchestration.",
    lifespan=lifespan,
)

cors_origins = settings.cors_origin_list
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials="*" not in cors_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health", response_model=HealthResponse, tags=["System"])
async def health_check() -> HealthResponse:
    """Return service health, ML model status, and active cache backend."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        model_loaded=ml_service.is_loaded,
        model_type=ml_service.model_type,
        model_metrics=ml_service.metrics,
        cache_backend=cache_service.backend,
        cache_ttl_seconds=cache_service.ttl_seconds,
    )


@app.post("/api/scan", response_model=ScanReport, tags=["Analysis"])
async def scan_url(payload: ScanRequest) -> ScanReport:
    """Validate, check cache, run concurrent security & ML analysis, persist to SQLite."""
    try:
        return await analyzer_service.analyze(payload.url)
    except InvalidUrlError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unhandled error scanning URL '%s': %s", payload.url, exc)
        raise HTTPException(
            status_code=500,
            detail="Internal error while analyzing URL. Please try again.",
        ) from exc


@app.get("/api/history", response_model=list[HistoryItem], tags=["History"])
async def get_history(limit: int = Query(default=20, ge=1, le=100)) -> list[HistoryItem]:
    """Return the most recent scans persisted in SQLite."""
    return await db_service.get_history(limit=limit)


@app.get("/api/stats", response_model=StatsResponse, tags=["Telemetry"])
async def get_stats() -> StatsResponse:
    """Return aggregate scan metrics (totals, verdict breakdown, cache hit rate)."""
    return await db_service.get_stats()


# Serve built frontend bundle when running from the unified root Dockerfile
_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
if _STATIC_DIR.is_dir():
    _ASSETS_DIR = _STATIC_DIR / "assets"
    if _ASSETS_DIR.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_ASSETS_DIR)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found")
        candidate = _STATIC_DIR / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(_STATIC_DIR / "index.html"))
