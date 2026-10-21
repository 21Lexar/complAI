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
a root ``UPLOAD_DIR``.  This module creates, resolves, and cleans up
those sandboxes.  No other module should construct sandbox paths
manually.
"""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path
from typing import Optional

from backend.utils.security import verify_path_within_sandbox


# ──────────────────────────────────────────────────────────────────────
# Root directories
# ──────────────────────────────────────────────────────────────────────

# Base directory that holds all upload sandboxes.
# Member 3's config.py may override this via an environment variable;
# we provide a sensible default that keeps uploads inside the project
# tree during development.
UPLOAD_DIR: Path = Path(__file__).resolve().parent.parent.parent / "uploads"

# Working copies for remediation (SR-7: preserve the original).
WORKCOPIES_DIR: Path = Path(__file__).resolve().parent.parent.parent / "workcopies"


# ──────────────────────────────────────────────────────────────────────
# Sandbox lifecycle
# ──────────────────────────────────────────────────────────────────────

def create_sandbox(run_id: Optional[str] = None) -> Path:
    """Create a new isolated sandbox directory for an upload.

    Returns the *resolved* path to the sandbox.  The sandbox is a fresh
    directory named after a UUID (or the given *run_id*) under
    ``UPLOAD_DIR``.

    If UPLOAD_DIR does not yet exist, it is created (along with any
    needed parents).
    """
    name = run_id or uuid.uuid4().hex
    sandbox = (UPLOAD_DIR / name).resolve()
    sandbox.mkdir(parents=True, exist_ok=True)
    return sandbox


def create_workcopy(sandbox: Path) -> Path:
    """Deep-copy a sandbox into ``WORKCOPIES_DIR`` for remediation.

    SR-7: the original project is preserved; all AI patches are applied
    only to the working copy.

    Returns the path to the working copy.
    """
    WORKCOPIES_DIR.mkdir(parents=True, exist_ok=True)
    dest = WORKCOPIES_DIR / sandbox.name
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(sandbox, dest)
    return dest.resolve()


def delete_sandbox(sandbox: Path) -> None:
    """Delete a sandbox after the run is complete.

    Verifies that the path is actually inside UPLOAD_DIR before
    removing, to prevent accidental deletion of unrelated directories.
    """
    verify_path_within_sandbox(sandbox, UPLOAD_DIR)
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
