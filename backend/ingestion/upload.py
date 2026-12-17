"""
backend/ingestion/upload.py
===========================
Safe ZIP reception and extraction engine for Compl-AI.

Owner  : Member 2 (Ingestion & SAST)
PRD refs: FR-1, FR-2, SR-1, SR-2, SR-3
SSD concepts:
    - Week 3 – Complete mediation (every entry validated via security.py)
    - Week 4 – Least privilege (sandbox isolation, non-executable perms)
    - Week 5 – Zip-bomb / resource-exhaustion mitigation

Extraction workflow
-------------------
1. Validate compressed archive size on disk             (pre-flight)
2. Open ZIP and validate the central directory          (pre-flight)
3. Extract each entry one-by-one with streaming checks  (runtime)
4. Strip executable permissions on each extracted file   (post-step)
5. Return the sandbox path for downstream consumers

All validation is delegated to ``backend.utils.security``; this module
never rolls its own checks.
"""

from __future__ import annotations

import logging
import shutil
import zipfile
from pathlib import Path
from typing import Any, Dict, NamedTuple, Optional

from backend.utils.security import (
    ArchiveValidationError,
    validate_archive_size,
    validate_zip_contents,
    verify_path_within_sandbox,
    strip_executable_permissions,
    MAX_SINGLE_FILE_SIZE,
)
from backend.ingestion.file_filter import filter_project
from backend.ingestion.project_map import build_project_tree
from backend.utils.paths import create_sandbox

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────

def receive_and_extract(
    archive_path: Path,
    run_id: Optional[str] = None,
) -> Path:
    """Safely extract *archive_path* into a new sandbox.

    Parameters
    ----------
    archive_path:
        Path to the uploaded ``.zip`` file on disk.
    run_id:
        Optional identifier for the sandbox directory name.

    Returns
    -------
    Path
        Resolved path to the sandbox containing the extracted project.

    Raises
    ------
    ArchiveValidationError
        If any pre-flight or runtime safety check fails.
    zipfile.BadZipFile
        If the file is not a valid ZIP archive.
    """
    archive_path = Path(archive_path).resolve()
    logger.info("Receiving archive: %s", archive_path.name)

    # ── Step 1: compressed-size pre-flight ────────────────────────
    validate_archive_size(archive_path)

    # ── Step 2: central-directory pre-flight ──────────────────────
    with zipfile.ZipFile(archive_path, "r") as zf:
        validate_zip_contents(zf)

        # ── Step 3: per-entry extraction with runtime checks ──────
        sandbox = create_sandbox(run_id)
        try:
            _extract_all(zf, sandbox)
        except Exception:
            # On any failure, clean up the partially-extracted sandbox
            # to avoid leaving behind unvalidated data.
            shutil.rmtree(sandbox, ignore_errors=True)
            raise

    logger.info(
        "Extraction complete → %s (%d items)",
        sandbox,
        sum(1 for _ in sandbox.rglob("*") if _.is_file()),
    )
    return sandbox


class IngestedProject(NamedTuple):
    sandbox: Path
    project_tree: Dict[str, Any]


def ingest_project(archive_path: Path, run_id: str) -> IngestedProject:
    """Extract, filter and map an upload. Unpacks as ``(sandbox, tree)``.

    Filtering deletes binaries, VCS data and dependency directories from
    the sandbox so scanners never see them. A failure leaves no sandbox.
    """
    sandbox = receive_and_extract(archive_path, run_id=run_id)
    try:
        retained = filter_project(sandbox, destructive=True)
        tree = build_project_tree(sandbox, file_list=retained)
    except Exception:
        shutil.rmtree(sandbox, ignore_errors=True)
        raise
    return IngestedProject(sandbox, tree)


# ──────────────────────────────────────────────────────────────────────
# Internal helpers
# ──────────────────────────────────────────────────────────────────────

def _extract_all(zf: zipfile.ZipFile, sandbox: Path) -> None:
    """Extract every entry one-by-one with containment and size checks.

    We intentionally avoid ``zf.extractall()`` because it does not let
    us validate each entry's *resolved* destination before writing to
    disk (defense in depth against path-traversal attacks that slip
    through the central-directory pre-flight).
    """
    for info in zf.infolist():
        # Skip directory entries; they are created implicitly.
        if info.is_dir():
            dest_dir = sandbox / info.filename
            dest_dir.mkdir(parents=True, exist_ok=True)
            continue

        dest = (sandbox / info.filename)

        # Runtime containment check (defense in depth on top of the
        # pre-flight in security.py).
        verify_path_within_sandbox(dest, sandbox)

        # Create parent directories.
        dest.parent.mkdir(parents=True, exist_ok=True)

        # Stream-extract with a size cap (catches entries whose
        # declared size in the central directory was forged to be
        # smaller than the actual payload).
        _stream_extract_member(zf, info, dest)

        # Step 4: strip executable permissions (least privilege).
        strip_executable_permissions(dest)


def _stream_extract_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    dest: Path,
) -> None:
    """Stream-extract a single ZIP member to *dest*, aborting if the
    actual bytes written exceed the per-file limit.

    This defends against forged central-directory headers that
    understate the real uncompressed size.
    """
    chunk_size = 64 * 1024  # 64 KiB
    bytes_written = 0

    with zf.open(info) as src, open(dest, "wb") as out:
        while True:
            chunk = src.read(chunk_size)
            if not chunk:
                break
            bytes_written += len(chunk)
            if bytes_written > MAX_SINGLE_FILE_SIZE:
                # Remove the partially-written file immediately.
                out.close()
                dest.unlink(missing_ok=True)
                raise ArchiveValidationError(
                    f"Entry '{info.filename}' actual uncompressed size "
                    f"exceeds the {MAX_SINGLE_FILE_SIZE:,}-byte per-file "
                    f"limit (possible forged header)."
                )
            out.write(chunk)
