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


MIN_API_TOKEN_CHARS = 16


def _validate_api_token(raw: str) -> Optional[str]:
    token = raw.strip()
    if not token:
        return None
    if len(token) < MIN_API_TOKEN_CHARS or not (token.isascii() and token.isprintable()):
        raise ConfigError(
            f"API_AUTH_TOKEN must be at least {MIN_API_TOKEN_CHARS} printable ASCII characters"
        )
    return token


_VALID_LLM_PROVIDERS = ("anthropic", "openai", "gemini")


def _validate_origin(origin: str) -> str:
    if origin == "*":
        raise ConfigError("DASHBOARD_ORIGIN must be a single origin, not '*'")
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.path not in ("", "/"):
        raise ConfigError("DASHBOARD_ORIGIN must look like http://host:port")
    return f"{parsed.scheme}://{parsed.netloc}"


def _validate_llm_provider(provider: str) -> str:
    norm = (provider or "anthropic").strip().lower()
    if norm not in _VALID_LLM_PROVIDERS:
        raise ConfigError(
            f"LLM_PROVIDER must be one of: {', '.join(_VALID_LLM_PROVIDERS)}"
        )
    return norm


def _validate_llm_base_url(raw: str) -> Optional[str]:
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    is_local = host in ("localhost", "127.0.0.1")
    if parsed.scheme == "https" and parsed.netloc:
        return cleaned
    if parsed.scheme == "http" and is_local and parsed.netloc:
        return cleaned
    raise ConfigError("LLM_BASE_URL must use https:// (or http://localhost / 127.0.0.1)")


def _get_optional_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer") from None
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return value


@dataclass(frozen=True)
class Settings:
    dashboard_origin: str
    max_upload_bytes: int
    scanner_timeout_seconds: int
    runs_dir: Path
    debug: bool
    semgrep_bin: str = "semgrep"
    llm_api_key: Optional[str] = field(default=None, repr=False)  # never printed
    llm_provider: str = "anthropic"
    llm_model: Optional[str] = None
    llm_base_url: Optional[str] = None
    llm_timeout_seconds: int = 60
    api_auth_token: Optional[str] = field(default=None, repr=False)  # never printed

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
        llm_provider=_validate_llm_provider(os.environ.get("LLM_PROVIDER", "anthropic")),
        llm_model=os.environ.get("LLM_MODEL", "").strip() or None,
        llm_base_url=_validate_llm_base_url(os.environ.get("LLM_BASE_URL", "")),
        llm_timeout_seconds=_get_optional_int("LLM_TIMEOUT_SECONDS", 60, 5, 300),
        api_auth_token=_validate_api_token(os.environ.get("API_AUTH_TOKEN", "")),
    )