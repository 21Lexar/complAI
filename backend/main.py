"""FastAPI application entry point.

Composition only: settings, CORS restricted to the dashboard origin, a
safe error handler and the API router. Debug is off by default and the
app never returns stack traces; configuration itself fails closed in
backend.config, so a missing or invalid setting stops startup.

Run with:  uvicorn backend.main:app
"""
import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.api.routes import router
from backend.config import get_settings

logger = logging.getLogger(__name__)

APP_TITLE = "Compl-AI API"
APP_VERSION = "0.1.0"
ALLOWED_METHODS = ["GET", "POST"]
ALLOWED_HEADERS = ["Content-Type", "Accept"]
GENERIC_ERROR = "Internal server error"


def create_app() -> FastAPI:
    settings = get_settings()
    application = FastAPI(title=APP_TITLE, version=APP_VERSION, debug=settings.debug)

    application.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.dashboard_origin],
        allow_credentials=False,
        allow_methods=ALLOWED_METHODS,
        allow_headers=ALLOWED_HEADERS,
    )

    application.include_router(router)

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled error on %s", request.url.path)
        return JSONResponse(status_code=500, content={"detail": GENERIC_ERROR})

    @application.get("/health", tags=["ops"])
    async def health() -> dict:
        return {"status": "ok"}

    return application


app = create_app()
