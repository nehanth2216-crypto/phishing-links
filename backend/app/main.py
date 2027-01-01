"""FastAPI application factory, security middleware, error envelope, and /admin SPA mount."""

from __future__ import annotations

from contextlib import asynccontextmanager
import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.cache import build_cache
from app.config import Settings, get_settings
from app.db import Base, create_db_engine, create_session_factory
from app.registry import ModelRegistry, RegistryError
from app.routers import admin, auth, public
from app.sandbox_client import SandboxClient
from app.service import AppState, sync_model_registry_to_db

logger = logging.getLogger("plc.api")


def create_app(
    settings: Settings | None = None,
    *,
    sandbox_client: SandboxClient | None = None,
    auto_create_schema: bool = False,
) -> FastAPI:
    cfg = settings or get_settings()
    cfg.validate_for_startup()

    engine = create_db_engine(cfg.database_url)
    session_factory = create_session_factory(engine)
    registry = ModelRegistry(cfg.model_store_dir)
    cache = build_cache(cfg.redis_url, cfg.cache_ttl_seconds, cfg.cache_max_entries)
    sbx_client = sandbox_client or SandboxClient(cfg)
    plc_state = AppState(cfg, registry, cache, sbx_client)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if auto_create_schema:
            Base.metadata.create_all(bind=engine)
        try:
            plc_state.load_active_model()
        except RegistryError as exc:
            logger.warning("Active model could not be loaded at startup: %s", exc)
        try:
            with session_factory() as db:
                sync_model_registry_to_db(db, registry)
        except Exception as exc:
            logger.warning("Model registry DB sync skipped at startup: %s", exc)
        yield
        engine.dispose()

    app = FastAPI(
        title="Phishing Link Checker API",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/api/docs" if cfg.env != "prod" else None,
        redoc_url=None,
    )
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.plc_state = plc_state

    # Strict CORS (explicit origins only, validated in Settings).
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.parsed_cors_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-API-Key", "X-CSRF-Token"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        else:
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
            )
        return response

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException):
        if isinstance(exc.detail, dict) and "code" in exc.detail and "message" in exc.detail:
            payload = {"error": {"code": exc.detail["code"], "message": exc.detail["message"]}}
        else:
            payload = {"error": {"code": "http_error", "message": str(exc.detail)}}
        return JSONResponse(status_code=exc.status_code, content=payload, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, _exc: RequestValidationError):
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"error": {"code": "validation_error", "message": "Request body or query parameters are invalid."}},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception):
        logger.exception("Unhandled error: %s", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": {"code": "internal_error", "message": "An unexpected server error occurred."}},
        )

    app.include_router(public.router)
    app.include_router(auth.router)
    app.include_router(admin.router)

    @app.get("/", include_in_schema=False)
    def root():
        if _ui_available(cfg.admin_ui_dist_dir):
            return FileResponse(
                str((cfg.admin_ui_dist_dir / "index.html").resolve()),
                headers={"Cache-Control": "no-cache, must-revalidate"},
            )
        return RedirectResponse(url="/api/v1/health")

    _mount_spa(app, cfg.admin_ui_dist_dir)
    return app


def _ui_available(dist_dir: Path) -> bool:
    return (dist_dir / "index.html").is_file()


def _mount_spa(app: FastAPI, dist_dir: Path) -> None:
    if not _ui_available(dist_dir):
        return
    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="spa-assets")
        app.mount("/admin/assets", StaticFiles(directory=str(assets_dir)), name="admin-assets")

    images_dir = dist_dir / "images"
    if images_dir.is_dir():
        app.mount("/images", StaticFiles(directory=str(images_dir)), name="spa-images")

    index_file = (dist_dir / "index.html").resolve()
    dist_resolved = dist_dir.resolve()

    @app.get("/admin", include_in_schema=False)
    @app.get("/admin/{spa_path:path}", include_in_schema=False)
    def serve_admin_spa(spa_path: str = ""):
        if spa_path:
            candidate = (dist_resolved / spa_path).resolve()
            try:
                candidate.relative_to(dist_resolved)
                if candidate.is_file():
                    return FileResponse(str(candidate))
            except ValueError:
                pass
        return FileResponse(
            str(index_file),
            headers={"Cache-Control": "no-cache, must-revalidate"},
        )


app = create_app()
