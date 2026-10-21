"""Shared safe-input helpers for the custom scanners.

Uploaded projects are untrusted, so every custom scanner walks and reads
them the same way:

- Only regular files are opened (lstat, so symlinks and FIFOs never are);
  binary and oversized files are skipped.
- Hard caps on file size, file count and path length, plus a cooperative
  Deadline checked per file, so a hostile archive cannot exhaust the host.
- Deterministic, sorted walk so Finding IDs stay stable across rescans.

The caps are passed in by each scanner (from its own module globals) so a
scanner's limits can still be overridden in tests.
"""
import os
import stat
from pathlib import Path
from typing import Callable, Optional

from backend.scanners.base import Deadline, ScannerFailure

MAX_FILE_BYTES = 1_000_000
MAX_LINE_CHARS = 2_000
MAX_FILES = 20_000
MAX_FINDINGS = 1_000
MAX_PATH_CHARS = 500  # must not exceed Finding.file_path max_length
MAX_EVIDENCE_CHARS = 200
DEADLINE_CHECK_EVERY = 500  # lines

SKIP_DIRS = frozenset(
    {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
     ".tox", ".mypy_cache", ".pytest_cache"}
)
SKIP_FILES = frozenset(
    {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
     "pipfile.lock", "composer.lock", "cargo.lock", "go.sum"}
)
SKIP_SUFFIXES = (
    ".min.js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".whl", ".woff", ".woff2", ".ttf", ".eot", ".pyc", ".so",
    ".dll", ".exe", ".class", ".jar",
)

TOO_MANY_FILES = "Project has too many files to scan"


def should_skip_file(filename: str) -> bool:
    lowered = filename.lower()
    return lowered in SKIP_FILES or lowered.endswith(SKIP_SUFFIXES)


def read_text(full_path: str, max_bytes: int) -> Optional[str]:
    """Read a regular, small, non-binary file; return None to skip it."""
    try:
        info = os.lstat(full_path)  # lstat: a symlink is not a regular file
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            return None
        with open(full_path, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError:
        return None
    if len(data) > max_bytes or b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def walk_project(
    root: str,
    deadline: Deadline,
    *,
    max_files: int,
    max_path_chars: int,
    accept: Callable[[str], bool],
):
    """Yield (rel_path, full_path, filename) for accepted regular files.

    Every file walked counts toward max_files (accepted or not) and the
    deadline is checked per file, matching the previous per-scanner loops.
    Raises ScannerFailure when the file cap is exceeded.
    """
    files_seen = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            deadline.check()
            files_seen += 1
            if files_seen > max_files:
                raise ScannerFailure(TOO_MANY_FILES)
            if not accept(filename):
                continue
            full_path = os.path.join(dirpath, filename)
            rel_path = Path(os.path.relpath(full_path, root)).as_posix()
            if len(rel_path) > max_path_chars:
                continue
            yield rel_path, full_path, filename
