"""Keep tests independent of the developer's .env: no real API key, no network LLM."""
import pytest


@pytest.fixture(autouse=True)
def isolate_from_dotenv(monkeypatch):
    for name in ("LLM_API_KEY", "LLM_PROVIDER", "LLM_MODEL", "LLM_BASE_URL",
                 "LLM_TIMEOUT_SECONDS", "API_AUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("backend.config.load_dotenv", lambda *a, **k: False)
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)
