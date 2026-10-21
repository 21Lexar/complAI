"""Common scanner interface.

Contract: every scanner exposes scan(project_path) -> list[Finding].
On failure a scanner raises ScannerFailure. run_scanner() catches it (and any
other exception) and returns a ScanResult with a ScannerError, so one broken
scanner never crashes the pipeline.
"""
import hashlib
import logging
import time
from abc import ABC, abstractmethod
from pathlib import Path

from backend.api.schemas import Finding, ScannerError, ScannerName, ScanResult

logger = logging.getLogger(__name__)


class ScannerFailure(Exception):
    """Raised by a scanner. The message must be safe to show to the user."""


class Deadline:
    """Cooperative timeout for pure-Python scanners.

    Call check() inside loops (e.g. once per file). Subprocess-based scanners
    should use subprocess.run(..., timeout=...) instead.
    """

    def __init__(self, seconds: float) -> None:
        self._end = time.monotonic() + seconds

    def check(self) -> None:
        if time.monotonic() > self._end:
            raise ScannerFailure("Scanner timed out")


def make_finding_id(
    scanner: ScannerName, rule_id: str, file_path: str, line_number: int | None
) -> str:
    """Deterministic ID so the same issue gets the same ID on rescan (before/after)."""
    raw = f"{scanner.value}|{rule_id}|{file_path}|{line_number}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class BaseScanner(ABC):
    name: ScannerName

    def __init__(self, timeout_seconds: int) -> None:
        self.timeout_seconds = timeout_seconds

    @abstractmethod
    def scan(self, project_path: Path) -> list[Finding]:
        """Scan an extracted project directory. Raise ScannerFailure on failure."""


def run_scanner(scanner: BaseScanner, project_path: Path) -> ScanResult:
    """Run one scanner; never raises."""
    try:
        if not project_path.is_dir():
            raise ScannerFailure("Project path is not a directory")
        return ScanResult(findings=scanner.scan(project_path))
    except ScannerFailure as exc:
        message = str(exc)[:300]
    except Exception:
        logger.exception("Scanner %s crashed", scanner.name.value)  # details stay server-side
        message = "Scanner failed unexpectedly"
    return ScanResult(errors=[ScannerError(scanner=scanner.name, message=message)])