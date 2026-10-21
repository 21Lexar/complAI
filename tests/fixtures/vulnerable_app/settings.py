"""
tests/fixtures/vulnerable_app/settings.py
==========================================
Deliberately insecure Django-style settings file.

Planted flaws:
    1. DEBUG = True            (django-debug-true)
    2. Hardcoded SECRET_KEY    (B105, hardcoded-password)
    3. Weak hash algorithm     (weak-hash)
"""

import hashlib

# ── 1. Django DEBUG = True ───────────────────────────────────────────
DEBUG = True

# ── 2. Hardcoded secret ─────────────────────────────────────────────
SECRET_KEY = "django-insecure-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

ALLOWED_HOSTS = ["*"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": "db.sqlite3",
        "PASSWORD": "root_password_123",  # hardcoded DB password
    }
}

# ── 3. Weak hash for token generation ────────────────────────────────
def generate_token(user_id: str) -> str:
    """Generate a token using SHA-1 (weak)."""
    return hashlib.sha1(user_id.encode()).hexdigest()
