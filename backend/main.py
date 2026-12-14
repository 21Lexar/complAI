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
APP_VERSION = "0.2.0"
ALLOWED_METHODS = ["GET", "POST", "DELETE"]
ALLOWED_HEADERS = ["Content-Type", "Accept"]
GENERIC_ERROR = "Internal server error"
TOO_LARGE_BODY = b'{"detail":"Request body exceeds the size limit"}'
MULTIPART_OVERHEAD_BYTES = 1024 * 1024  # boundaries + part headers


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
