"""FastAPI application entry point.

Composition only: settings, CORS restricted to the dashboard origin, a
safe error handler and the API router. Debug is off by default and the
app never returns stack traces; configuration itself fails closed in
backend.config, so a missing or invalid setting stops startup.

Run with:  uvicorn backend.main:app
"""
import hmac
import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.api.routes import router
from backend.config import get_settings
from backend.utils.audit_log import audit

logger = logging.getLogger(__name__)

APP_TITLE = "Compl-AI API"
APP_VERSION = "0.2.0"
ALLOWED_METHODS = ["GET", "POST", "DELETE"]
ALLOWED_HEADERS = ["Content-Type", "Accept", "Authorization"]
GENERIC_ERROR = "Internal server error"
TOO_LARGE_BODY = b'{"detail":"Request body exceeds the size limit"}'
MULTIPART_OVERHEAD_BYTES = 1024 * 1024  # boundaries + part headers
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend" / "dist"
UI_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self' http://127.0.0.1:8000 http://localhost:8000; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


UNAUTHORIZED_BODY = b'{"detail":"Missing or invalid API token"}'


class ApiTokenMiddleware:
    """Require ``Authorization: Bearer <token>`` on /api/ when a token is set.

    Pure ASGI, so an unauthenticated upload is refused before its body is read.
    """

    def __init__(self, app, token: str) -> None:
        self.app = app
        self.expected = f"Bearer {token}".encode("ascii")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api/"):
            await self.app(scope, receive, send)
            return
        supplied = dict(scope.get("headers", [])).get(b"authorization", b"")
        if hmac.compare_digest(supplied, self.expected):
            await self.app(scope, receive, send)
            return
        audit("auth_failed", method=scope["method"])
        await send({
            "type": "http.response.start",
            "status": 401,
            "headers": [(b"content-type", b"application/json"),
                        (b"content-length", str(len(UNAUTHORIZED_BODY)).encode()),
                        (b"www-authenticate", b"Bearer")],
        })
        await send({"type": "http.response.body", "body": UNAUTHORIZED_BODY})


class _BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    """Cap request bodies while they stream in (pure ASGI).

    Starlette parses multipart uploads (spooling them to disk) before the
    endpoint runs, so a size check inside the endpoint alone cannot stop
    an oversized upload from being received. This middleware:
    - rejects a declared Content-Length over the cap without reading it;
    - counts the bytes actually received (Content-Length is not trusted,
      chunked bodies have none) and aborts once the cap is passed.
    Either way the client gets 413 and the endpoint never runs.
    """

    def __init__(self, app, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def _reject(self, send) -> None:
        audit("upload_rejected", reason="Request body exceeds the size limit")
        await send({
            "type": "http.response.start",
            "status": 413,
            "headers": [(b"content-type", b"application/json"),
                        (b"content-length", str(len(TOO_LARGE_BODY)).encode())],
        })
        await send({"type": "http.response.body", "body": TOO_LARGE_BODY})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    declared = -1
                if declared < 0 or declared > self.max_bytes:
                    await self._reject(send)
                    return

        received = 0
        exceeded = False
        response_started = False

        async def limited_receive():
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    exceeded = True
                    raise _BodyTooLarge()
            return message

        async def guarded_send(message):
            nonlocal response_started
            if exceeded:
                return  # the 413 below replaces whatever the app answers
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except _BodyTooLarge:
            pass
        if exceeded and not response_started:
            await self._reject(send)


def create_app() -> FastAPI:
    settings = get_settings()
    application = FastAPI(title=APP_TITLE, version=APP_VERSION, debug=settings.debug)

    application.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.max_upload_bytes + MULTIPART_OVERHEAD_BYTES,
    )
    # Added before CORS so CORS wraps it: preflights pass and a 401 is readable.
    if settings.api_auth_token:
        application.add_middleware(ApiTokenMiddleware, token=settings.api_auth_token)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.dashboard_origin],
        allow_credentials=False,
        allow_methods=ALLOWED_METHODS,
        allow_headers=ALLOWED_HEADERS,
    )

    application.include_router(router)

    @application.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'none'; frame-ancestors 'none'",
            )
        elif not request.url.path.startswith(("/docs", "/openapi.json", "/redoc")):
            response.headers.setdefault("Content-Security-Policy", UI_CSP)
        return response

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled error on %s", request.url.path)
        return JSONResponse(status_code=500, content={"detail": GENERIC_ERROR})

    @application.get("/health", tags=["ops"])
    async def health() -> dict:
        return {"status": "ok"}

    if FRONTEND_DIR.is_dir() and (FRONTEND_DIR / "index.html").is_file():
        application.mount(
            "/assets",
            StaticFiles(directory=str(FRONTEND_DIR / "assets"), check_dir=False),
            name="frontend-assets",
        )

        @application.get("/", include_in_schema=False)
        async def serve_ui() -> FileResponse:
            return FileResponse(
                FRONTEND_DIR / "index.html",
                media_type="text/html; charset=utf-8",
            )

    return application


app = create_app()
