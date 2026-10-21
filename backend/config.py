"""Application settings. Fails closed: a missing or invalid value stops startup.

Error messages name the setting but never print its value.
"""
import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

_ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


class ConfigError(RuntimeError):
    """Raised when configuration is missing or invalid."""


def _get_required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"Missing required setting: {name}")
    return value


def _get_int(name: str, minimum: int, maximum: int) -> int:
    raw = _get_required(name)
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer") from None
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return value


def _get_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if raw == "":
        return default
    if raw in ("true", "1", "yes"):
        return True
    if raw in ("false", "0", "no"):
        return False
    raise ConfigError(f"{name} must be true or false")


def _validate_origin(origin: str) -> str:
    if origin == "*":
        raise ConfigError("DASHBOARD_ORIGIN must be a single origin, not '*'")
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.path not in ("", "/"):
        raise ConfigError("DASHBOARD_ORIGIN must look like http://host:port")
    return f"{parsed.scheme}://{parsed.netloc}"


@dataclass(frozen=True)
class Settings:
    dashboard_origin: str
    max_upload_bytes: int
    scanner_timeout_seconds: int
    runs_dir: Path
    debug: bool
    semgrep_bin: str = "semgrep"
    llm_api_key: Optional[str] = field(default=None, repr=False)  # never printed

    def require_llm_key(self) -> str:
        """Called by agent/ (week 4). Fails closed if the key is absent."""
        if not self.llm_api_key or self.llm_api_key == "your-api-key-here":
            raise ConfigError("Missing required setting: LLM_API_KEY")
        return self.llm_api_key


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    load_dotenv(_ENV_FILE)  # does not override variables already in the environment
    return Settings(
        dashboard_origin=_validate_origin(_get_required("DASHBOARD_ORIGIN")),
        max_upload_bytes=_get_int("MAX_UPLOAD_MB", 1, 200) * 1024 * 1024,
        scanner_timeout_seconds=_get_int("SCANNER_TIMEOUT_SECONDS", 1, 600),
        runs_dir=Path(_get_required("RUNS_DIR")),
        debug=_get_bool("DEBUG", default=False),
        semgrep_bin=os.environ.get("SEMGREP_BIN", "semgrep").strip() or "semgrep",
        llm_api_key=os.environ.get("LLM_API_KEY") or None,
    )