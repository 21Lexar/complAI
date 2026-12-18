"""Compl-AI Claude-style UI launcher (Developer 4).

Serves the built React app (frontend/dist) strictly on
127.0.0.1:8501 (matching DASHBOARD_ORIGIN in .env.example) with strict
CSP and security headers, and optionally opens a browser or desktop-style
app window.

Build first:  cd frontend && npm ci && npm run build

Usage:
  python app.py              # serve UI on http://localhost:8501
  python app.py --open       # serve UI and open default browser
  python app.py --desktop    # serve UI and attempt Chromium/Edge --app window
"""

from __future__ import annotations

import argparse
import functools
import mimetypes
import re
import shutil
import subprocess
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from backend.utils.security import ArchiveValidationError, verify_path_within_sandbox

FRONTEND_DIR = Path(__file__).resolve().parent / "frontend" / "dist"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8501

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

# Flat, hashed build outputs only: no separators, no dotfiles.
_ASSET_NAME_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:js|css|svg|png|woff2)")


class SecureUIHandler(BaseHTTPRequestHandler):
    """Serve only allowlisted static UI files inside frontend/ with CSP headers."""

    def __init__(self, *args, frontend_dir: Path, **kwargs) -> None:
        self._frontend_dir = frontend_dir.resolve()
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", UI_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def do_GET(self) -> None:  # noqa: N802
        path_only = self.path.split("?", 1)[0]
        if path_only in ("/", "/index.html"):
            rel = "index.html"
        elif path_only.startswith("/assets/"):
            name = path_only[len("/assets/") :]
            if not _ASSET_NAME_RE.fullmatch(name):
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            rel = f"assets/{name}"
        else:
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        try:
            target = verify_path_within_sandbox(
                self._frontend_dir / rel, self._frontend_dir
            )
        except ArchiveValidationError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        if not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        mime, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(data)


def _launch_desktop_window(url: str) -> bool:
    for browser in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
        exe = shutil.which(browser)
        if exe:
            subprocess.Popen([exe, f"--app={url}"])
            return True
    return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Compl-AI Claude-style UI server")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--open", action="store_true", help="Open UI in browser")
    parser.add_argument(
        "--desktop",
        action="store_true",
        help="Launch in Chromium/Edge standalone app window if available",
    )
    args = parser.parse_args()

    if not (FRONTEND_DIR / "index.html").is_file():
        raise FileNotFoundError("UI is not built. Run: cd frontend && npm ci && npm run build")

    handler = functools.partial(SecureUIHandler, frontend_dir=FRONTEND_DIR)
    server = ThreadingHTTPServer((DEFAULT_HOST, args.port), handler)
    url = f"http://localhost:{args.port}/"
    print(f"Compl-AI UI running at {url} (Ctrl+C to stop)")

    if args.desktop:
        if not _launch_desktop_window(url):
            webbrowser.open(url)
    elif args.open:
        webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
