"""
backend/utils/paths.py
======================
Sandbox directory management and path helpers for Compl-AI.

Owner  : Member 2 (Ingestion & SAST)
PRD refs: SR-2, SR-3, SR-7
SSD concepts:
    - Week 4 – Least privilege / sandbox isolation
    - Week 3 – Defense in depth (paths are always re-verified)

Every uploaded project is extracted into its own isolated sandbox under
``RUNS_DIR/sandboxes``; remediation copies live in ``RUNS_DIR/workcopies``.  This module creates, resolves, and cleans up
those sandboxes.  No other module should construct sandbox paths
manually.
"""

from __future__ import annotations

import os
import shutil
import stat
import uuid
from pathlib import Path
from typing import Optional

from backend.config import ConfigError, get_settings
from backend.storage.runs import RUN_ID_RE
from backend.utils.security import (
    ArchiveValidationError,
    strip_executable_permissions,
    verify_path_within_sandbox,
)


# ──────────────────────────────────────────────────────────────────────
# Root directories
# ──────────────────────────────────────────────────────────────────────

# Overrides for tests. Leave as None to derive the roots from RUNS_DIR.
UPLOAD_DIR: Optional[Path] = None
WORKCOPIES_DIR: Optional[Path] = None

_DEFAULT_RUNS_DIR = Path(__file__).resolve().parent.parent.parent / "runs"


def _runs_dir() -> Path:
    try:
        return get_settings().runs_dir
    except ConfigError:  # unconfigured library use (unit tests, scripts)
        return Path(os.environ.get("RUNS_DIR") or _DEFAULT_RUNS_DIR)


def sandbox_root() -> Path:
    return (UPLOAD_DIR or _runs_dir() / "sandboxes").resolve()


def workcopy_root() -> Path:
    return (WORKCOPIES_DIR or _runs_dir() / "workcopies").resolve()


def _child_of(root: Path, name: str) -> Path:
    """Return root/name, refusing anything that is not strictly inside root."""
    child = verify_path_within_sandbox(root / name, root)
    if child == root:
        raise ArchiveValidationError("Refusing to use a storage root as a run")
    return child


def _run_dir(root: Path, run_id: str) -> Path:
    if not RUN_ID_RE.fullmatch(run_id or ""):
        raise ArchiveValidationError("Invalid run_id")
    return _child_of(root, run_id)


# ──────────────────────────────────────────────────────────────────────
# Sandbox lifecycle
# ──────────────────────────────────────────────────────────────────────

def create_sandbox(run_id: Optional[str] = None) -> Path:
    """Create a new isolated sandbox directory for an upload.

    Returns the *resolved* path: a fresh directory named after a UUID (or
    the given *run_id*) under the sandbox root.
    """
    sandbox = _child_of(sandbox_root(), run_id or uuid.uuid4().hex)
    sandbox.mkdir(mode=0o700, parents=True, exist_ok=True)
    return sandbox


def get_sandbox(run_id: str) -> Path:
    """Path of a run's sandbox (which may not exist)."""
    return _run_dir(sandbox_root(), run_id)


def get_workcopy(run_id: str) -> Path:
    """Path of a run's working copy (which may not exist)."""
    return _run_dir(workcopy_root(), run_id)


def _reject_symlinks(tree: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(tree):
        for name in dirnames + filenames:
            if stat.S_ISLNK(os.lstat(os.path.join(dirpath, name)).st_mode):
                raise ArchiveValidationError("Sandbox contains a symlink")


def create_workcopy(sandbox: Path) -> Path:
    """Deep-copy a sandbox into the workcopy root for remediation.

    SR-7: the original project is preserved; all AI patches are applied
    only to the working copy. Symlinks are refused and no file is left
    executable.
    """
    if sandbox.is_symlink():
        raise ArchiveValidationError("Sandbox is a symlink")
    _reject_symlinks(sandbox)
    dest = _child_of(workcopy_root(), sandbox.name)
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if dest.exists():
        shutil.rmtree(dest)
    # symlinks=True: never follow a link swapped in after the check above.
    shutil.copytree(sandbox, dest, symlinks=True)
    _reject_symlinks(dest)
    for path in dest.rglob("*"):
        if path.is_file():
            strip_executable_permissions(path)
    return dest


def delete_workcopy(run_id: str) -> None:
    workcopy = get_workcopy(run_id)
    if workcopy.exists():
        shutil.rmtree(workcopy)


def delete_sandbox(sandbox: Path) -> None:
    """Delete a sandbox after the run is complete.

    Verifies that the path is strictly inside the sandbox root before
    removing, to prevent accidental deletion of unrelated directories.
    """
    root = sandbox_root()
    if verify_path_within_sandbox(sandbox, root) == root:
        raise ArchiveValidationError("Refusing to delete the sandbox root")
    if sandbox.exists():
        shutil.rmtree(sandbox)


# ──────────────────────────────────────────────────────────────────────
# Path resolution helpers
# ──────────────────────────────────────────────────────────────────────

def resolve_within_sandbox(relative: str, sandbox: Path) -> Path:
    """Join *relative* to *sandbox* and verify containment.

    Returns the resolved absolute path.
    Raises ``ArchiveValidationError`` (from security.py) if the result
    would escape the sandbox.
    """
    candidate = (sandbox / relative).resolve()
    verify_path_within_sandbox(candidate, sandbox)
    return candidate


def relative_to_sandbox(absolute: Path, sandbox: Path) -> str:
    """Return the POSIX-style relative path of *absolute* within
    *sandbox*.

    Used to produce clean, forward-slash paths for findings and the
    project tree, regardless of the host OS.
    """
    return absolute.resolve().relative_to(sandbox.resolve()).as_posix()
