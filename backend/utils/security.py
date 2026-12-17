"""
backend/utils/security.py
=========================
Central security-validation helpers for Compl-AI.

Owner  : Member 2 (Ingestion & SAST)
PRD refs: SR-1, SR-2, FR-2
SSD concepts:
    - Week 3 – Complete mediation & defense in depth
    - Week 5 – Resource-exhaustion / zip-bomb mitigation

Every file path and every archive that enters the system passes through
these checks.  No caller should roll its own validation – this module is
the single enforcement point (complete mediation).

Limits are intentionally strict for the MVP; they can be relaxed via
backend/config.py (owned by Member 3) once the team agrees on higher
ceilings.
"""

from __future__ import annotations

import os
import re
import stat
import unicodedata
import zipfile
from pathlib import Path, PurePosixPath
from typing import Dict, List, Tuple

from backend.config import ConfigError, get_settings


# ──────────────────────────────────────────────────────────────────────
# Configurable safety limits  (SR-2, FR-2)
# ──────────────────────────────────────────────────────────────────────
MAX_ARCHIVE_SIZE: int = 25 * 1024 * 1024        # 25 MB compressed
MAX_UNCOMPRESSED_SIZE: int = 100 * 1024 * 1024   # 100 MB total uncompressed
MAX_SINGLE_FILE_SIZE: int = 10 * 1024 * 1024     # 10 MB per extracted file
MAX_FILE_COUNT: int = 1_000                       # max entries in the archive
MAX_COMPRESSION_RATIO: float = 10.0               # compressed → uncompressed
MAX_PATH_DEPTH: int = 8                           # directory nesting depth
MAX_FILENAME_LENGTH: int = 255                    # per component

# Characters explicitly forbidden in filenames (beyond OS limits)
_UNSAFE_FILENAME_RE = re.compile(r'[<>:"|?*\x00-\x1f\\]')


# ──────────────────────────────────────────────────────────────────────
# Archive-level pre-flight checks
# ──────────────────────────────────────────────────────────────────────

class ArchiveValidationError(Exception):
    """Raised when an uploaded archive violates a safety constraint."""


def _max_archive_size() -> int:
    """MAX_UPLOAD_MB when configured, so the API and ingestion agree."""
    try:
        return get_settings().max_upload_bytes
    except ConfigError:
        return MAX_ARCHIVE_SIZE


def validate_archive_size(archive_path: Path) -> None:
    """Reject the archive if it exceeds the configured upload limit.

    Called *before* any decompression attempt so that oversized uploads
    are rejected immediately (defense in depth, fail early).
    """
    size = archive_path.stat().st_size
    limit = _max_archive_size()
    if size > limit:
        raise ArchiveValidationError(
            f"Archive size {size:,} bytes exceeds the "
            f"{limit:,}-byte limit."
        )


def validate_zip_contents(zf: zipfile.ZipFile) -> None:
    """Inspect the ZIP central directory and reject it if any limit is
    violated.  This runs *before* extraction.

    Checks performed (SR-2):
        1. Total entry count           ≤ MAX_FILE_COUNT
        2. Total uncompressed size     ≤ MAX_UNCOMPRESSED_SIZE
        3. Per-file uncompressed size  ≤ MAX_SINGLE_FILE_SIZE
        4. Compression ratio           ≤ MAX_COMPRESSION_RATIO
        5. Path traversal detection    (no ".." or absolute paths)
        6. Path depth                  ≤ MAX_PATH_DEPTH
        7. Filename sanity             (no control chars, safe length)
        8. No symlink entries
        9. No duplicate or case-colliding names
    """
    infos: List[zipfile.ZipInfo] = zf.infolist()

    # --- 1. entry count ---
    if len(infos) > MAX_FILE_COUNT:
        raise ArchiveValidationError(
            f"Archive contains {len(infos)} entries; "
            f"limit is {MAX_FILE_COUNT}."
        )

    _check_name_collisions(infos)

    total_uncompressed: int = 0

    for info in infos:
        # --- 5. path traversal ---
        _check_path_traversal(info.filename)

        # --- 6. path depth ---
        _check_path_depth(info.filename)

        # --- 7. filename safety ---
        _check_filename_safety(info.filename)

        # --- 8. no symlinks (Unix mode lives in the high 16 bits) ---
        if stat.S_ISLNK(info.external_attr >> 16):
            raise ArchiveValidationError(
                f"Symlink entry in archive: '{info.filename}'"
            )

        # Directories have file_size == 0; skip size accounting.
        if info.is_dir():
            continue

        # --- 3. per-file size ---
        if info.file_size > MAX_SINGLE_FILE_SIZE:
            raise ArchiveValidationError(
                f"Entry '{info.filename}' uncompressed size "
                f"{info.file_size:,} bytes exceeds "
                f"the {MAX_SINGLE_FILE_SIZE:,}-byte per-file limit."
            )

        # --- 4. compression ratio (zip-bomb indicator) ---
        if info.compress_size > 0:
            ratio = info.file_size / info.compress_size
            if ratio > MAX_COMPRESSION_RATIO:
                raise ArchiveValidationError(
                    f"Entry '{info.filename}' has a compression ratio of "
                    f"{ratio:.1f}:1 (limit is {MAX_COMPRESSION_RATIO:.0f}:1). "
                    f"Possible zip bomb."
                )

        total_uncompressed += info.file_size

    # --- 2. total uncompressed size ---
    if total_uncompressed > MAX_UNCOMPRESSED_SIZE:
        raise ArchiveValidationError(
            f"Total uncompressed size {total_uncompressed:,} bytes exceeds "
            f"the {MAX_UNCOMPRESSED_SIZE:,}-byte limit."
        )


# ──────────────────────────────────────────────────────────────────────
# Path-level helpers
# ──────────────────────────────────────────────────────────────────────

def _check_path_traversal(member_name: str) -> None:
    """Reject entries whose name would escape the extraction directory.

    Catches:
        * ``..`` components anywhere in the path
        * Absolute POSIX paths (leading ``/``)
        * Windows drive letters (``C:``, ``D:\\``, etc.)
        * UNC paths (``\\\\server\\share``)
    """
    normed = PurePosixPath(member_name)

    if normed.is_absolute():
        raise ArchiveValidationError(
            f"Absolute path in archive entry: '{member_name}'"
        )

    # PurePosixPath does not recognise Windows drive letters as absolute.
    # Check explicitly so a crafted ZIP with "C:/Windows/..." is caught.
    if re.match(r'^[A-Za-z]:', member_name):
        raise ArchiveValidationError(
            f"Windows drive letter in archive entry: '{member_name}'"
        )

    # UNC paths (\\server\share or //server/share).
    if member_name.startswith(('\\\\', '//')):
        raise ArchiveValidationError(
            f"UNC path in archive entry: '{member_name}'"
        )

    for part in normed.parts:
        if part == "..":
            raise ArchiveValidationError(
                f"Path traversal detected in archive entry: '{member_name}'"
            )


def _check_name_collisions(infos: List[zipfile.ZipInfo]) -> None:
    """Reject entries that would overwrite each other on any filesystem,
    including case-insensitive ones (Windows, macOS)."""
    seen: Dict[str, Tuple[str, bool]] = {}  # folded path -> (spelling, is_dir)
    for info in infos:
        parts = PurePosixPath(info.filename).parts
        for depth in range(1, len(parts) + 1):
            spelling = "/".join(parts[:depth])
            is_dir = depth < len(parts) or info.is_dir()
            key = unicodedata.normalize("NFC", spelling).casefold()
            previous = seen.get(key)
            # Only the same directory, spelled the same way, may repeat.
            if previous and not (is_dir and previous == (spelling, True)):
                raise ArchiveValidationError(
                    f"Colliding archive entry names: '{info.filename}'"
                )
            seen[key] = (spelling, is_dir)


def _check_path_depth(member_name: str) -> None:
    """Reject entries whose directory nesting exceeds MAX_PATH_DEPTH."""
    depth = len(PurePosixPath(member_name).parts)
    if depth > MAX_PATH_DEPTH:
        raise ArchiveValidationError(
            f"Entry '{member_name}' has depth {depth}; "
            f"limit is {MAX_PATH_DEPTH}."
        )


def _check_filename_safety(member_name: str) -> None:
    """Reject entries with control characters, overlong components, or
    other OS-unsafe patterns."""
    for component in PurePosixPath(member_name).parts:
        if len(component) > MAX_FILENAME_LENGTH:
            raise ArchiveValidationError(
                f"Path component '{component[:60]}…' exceeds "
                f"{MAX_FILENAME_LENGTH}-character limit."
            )
        if _UNSAFE_FILENAME_RE.search(component):
            raise ArchiveValidationError(
                f"Unsafe characters in path component: "
                f"'{component}'"
            )


# ──────────────────────────────────────────────────────────────────────
# Post-extraction containment verification
# ──────────────────────────────────────────────────────────────────────

def verify_path_within_sandbox(file_path: Path, sandbox: Path) -> Path:
    """Resolve *file_path* and confirm it is inside *sandbox*.

    Returns the resolved path on success.
    Raises ``ArchiveValidationError`` if the resolved path escapes the
    sandbox (defence against symlink or junction tricks).

    SSD concept – Week 4: Least privilege / sandbox isolation.
    """
    resolved = file_path.resolve()
    sandbox_resolved = sandbox.resolve()

    # On Windows, resolve() already normalizes case.  We use
    # os.path.commonpath as a portable containment check.
    try:
        common = Path(os.path.commonpath([resolved, sandbox_resolved]))
    except ValueError:
        # Different drives on Windows → definitely not contained.
        raise ArchiveValidationError(
            f"Path '{resolved}' is not inside sandbox '{sandbox_resolved}'."
        )

    if common != sandbox_resolved:
        raise ArchiveValidationError(
            f"Path '{resolved}' escapes sandbox '{sandbox_resolved}'."
        )
    return resolved


def strip_executable_permissions(file_path: Path) -> None:
    """Remove the executable bit from an extracted file.

    SSD concept – Week 4: Least privilege – never mark extracted files
    executable.

    On Windows this is effectively a no-op because NTFS does not use
    Unix permission bits, but we keep the call for cross-platform
    correctness.
    """
    if os.name != "nt":
        current = file_path.stat().st_mode
        # Keep read/write for owner, strip everything else.
        file_path.chmod(current & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))


# ──────────────────────────────────────────────────────────────────────
# Filename sanitisation (for display / logging, not for disk I/O)
# ──────────────────────────────────────────────────────────────────────

def sanitize_filename(name: str) -> str:
    """Return a sanitised version of *name* suitable for display.

    Replaces unsafe characters with underscores and collapses runs.
    This is NOT used to determine the extraction path (we use the
    original validated name for that).  It is used when showing
    filenames in findings and reports to prevent log-injection or
    terminal-escape attacks (SR-11).
    """
    cleaned = _UNSAFE_FILENAME_RE.sub("_", name)
    # Collapse consecutive underscores.
    cleaned = re.sub(r"_+", "_", cleaned)
    return cleaned.strip("_") or "unnamed"
