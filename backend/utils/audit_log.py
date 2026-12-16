"""Structured security audit log (PISF-LG-01 / PISF-LG-02).

One JSON object per line, appended to RUNS_DIR/audit.log (mode 0600). Every
string is secret-masked and stripped of control characters before it is
written, so a crafted project name can neither leak a secret nor forge a line.

A write failure is reported to the server log and does not fail the request.
"""
import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from backend.compliance.report import mask_sensitive_content
from backend.config import ConfigError, get_settings
from backend.utils.security import sanitize_filename

logger = logging.getLogger(__name__)

AUDIT_LOG_NAME = "audit.log"
MAX_FIELD_CHARS = 200
MAX_LIST_ITEMS = 50

# The secret masker treats any 32-hex string as a secret. Our own run ids have
# that shape and must stay readable, so exactly that field and shape is exempt.
_RUN_ID_RE = re.compile(r"^[0-9a-f]{32}$")

_lock = threading.Lock()


def _clean(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, (list, tuple, set)):
        return [_clean(item) for item in list(value)[:MAX_LIST_ITEMS]]
    text = mask_sensitive_content(unquote(str(value)))
    text = "".join(ch if ch.isprintable() else "_" for ch in text)
    return sanitize_filename(text)[:MAX_FIELD_CHARS]


def audit(event: str, **fields: Any) -> None:
    """Append one audit event."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": _clean(event),
        **{key: (value if key == "run_id" and _RUN_ID_RE.fullmatch(str(value))
                 else _clean(value))
           for key, value in fields.items()},
    }
    line = (json.dumps(entry) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        runs_dir = get_settings().runs_dir
        runs_dir.mkdir(parents=True, exist_ok=True)
        with _lock:
            descriptor = os.open(runs_dir / AUDIT_LOG_NAME, flags, 0o600)
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(descriptor, 0o600)
                os.write(descriptor, line)
            finally:
                os.close(descriptor)
    except (OSError, ConfigError):
        logger.exception("Could not write audit event %s", entry["event"])
