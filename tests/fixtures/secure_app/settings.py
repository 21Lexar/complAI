"""
tests/fixtures/secure_app/settings.py
======================================
Secure Django-style settings — counterpart to vulnerable_app/settings.py.

Should produce zero SAST findings.
"""

import hashlib
import os
import secrets

# ── Secrets from environment ─────────────────────────────────────────
DEBUG = False
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", secrets.token_hex(50))

ALLOWED_HOSTS = ["localhost", "127.0.0.1"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": "db.sqlite3",
        # Password from environment, not hardcoded
        "PASSWORD": os.environ.get("DB_PASSWORD", ""),
    }
}


# ── Strong hashing ──────────────────────────────────────────────────
def generate_token(user_id: str) -> str:
    """Generate a token using SHA-256 (strong)."""
    salt = secrets.token_hex(16)
    return hashlib.sha256((salt + user_id).encode()).hexdigest()
