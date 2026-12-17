"""
backend/ingestion/file_filter.py
================================
Binary, cache, and vendor directory filtering for Compl-AI.

Owner  : Member 2 (Ingestion & SAST)
PRD refs: FR-3
SSD concepts:
    - Week 3 – Defense in depth (filter layer on top of extraction)

After a project has been safely extracted, this module walks the sandbox
and removes (or marks) files and directories that are irrelevant to
security scanning:

* Binary and image files
* Version-control metadata (``.git``)
* Dependency directories (``node_modules``, ``__pycache__``, ``.venv``)
* Build artefacts and IDE configuration
* Generated / compiled files

The result is a *lean* file tree that contains only source code and
configuration files, which is what the scanners actually need.
"""

from __future__ import annotations

import logging
import mimetypes
import shutil
from pathlib import Path
from typing import List, Set

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────
# Directories to skip entirely (case-insensitive on Windows)
# ──────────────────────────────────────────────────────────────────────

IGNORED_DIRS: Set[str] = {
    ".git",
    ".svn",
    ".hg",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    ".env",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".eggs",
    "dist",
    "build",
    ".idea",
    ".vscode",
    ".DS_Store",
    "vendor",
    "bower_components",
    ".next",
    ".nuxt",
    "coverage",
    ".coverage",
    "htmlcov",
    ".terraform",
}


# ──────────────────────────────────────────────────────────────────────
# File extensions to skip
# ──────────────────────────────────────────────────────────────────────

# Binary / compiled / image / media extensions that are never useful for
# static-analysis scanners.
IGNORED_EXTENSIONS: Set[str] = {
    # Compiled / bytecode
    ".pyc", ".pyo", ".class", ".o", ".obj", ".so", ".dll", ".dylib",
    ".exe", ".bin", ".wasm",
    # Archives (already extracted; nested archives are not supported)
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    # Images
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".tiff", ".tif",
    # Media
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".ogg", ".flac", ".webm",
    # Fonts
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    # Documents (non-code)
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    # Database
    ".db", ".sqlite", ".sqlite3",
    # Lock files (large, not security-relevant for SAST)
    ".lock",
    # Minified bundles
    ".min.js", ".min.css",
    # Map files
    ".map",
}

# Exact filenames to ignore (case-sensitive).
IGNORED_FILENAMES: Set[str] = {
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    ".gitkeep",
}

# Pre-computed lowercase set for case-insensitive directory matching.
_IGNORED_DIRS_LOWER: Set[str] = {d.lower() for d in IGNORED_DIRS}

# Extensions that are always considered source / config and should be
# kept (used as a positive filter when MIME-type detection is uncertain).
KEPT_EXTENSIONS: Set[str] = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs", ".rb",
    ".php", ".c", ".cpp", ".h", ".hpp", ".cs", ".swift", ".kt",
    ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
    ".html", ".htm", ".css", ".scss", ".sass", ".less",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".xml", ".csv", ".env", ".example", ".txt", ".md", ".rst",
    ".sql", ".graphql", ".proto",
    ".dockerfile", ".tf", ".hcl",
    ".gitignore", ".dockerignore", ".editorconfig",
    ".eslintrc", ".prettierrc", ".flake8",
    # Key material must survive filtering so the secrets scanner sees it
    # (MIME guessing files several of these under application/*).
    ".pem", ".key", ".crt", ".cer", ".pgp", ".asc", ".ppk",
}


# ──────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────

def filter_project(sandbox: Path, *, destructive: bool = True) -> List[Path]:
    """Walk *sandbox* and return only the files relevant for scanning.

    Parameters
    ----------
    sandbox:
        Root directory of the extracted project.
    destructive:
        If ``True`` (default), ignored directories and files are
        **deleted** from disk so that scanners never see them.
        If ``False``, they are simply omitted from the returned list.

    Returns
    -------
    list[Path]
        Sorted list of absolute paths to the retained files.
    """
    retained: List[Path] = []
    removed_dirs = 0
    removed_files = 0

    for item in sorted(sandbox.rglob("*")):
        # --- directory filtering ---
        if item.is_dir():
            if item.name.lower() in _IGNORED_DIRS_LOWER:
                if destructive:
                    shutil.rmtree(item, ignore_errors=True)
                    removed_dirs += 1
                continue
            # Don't add directories to the retained list; we only want
            # files.
            continue

        # --- check if any ancestor is an ignored directory ---
        if _in_ignored_directory(item, sandbox):
            if destructive and item.exists():
                item.unlink(missing_ok=True)
                removed_files += 1
            continue

        # --- file-level filtering ---
        if _should_ignore_file(item):
            if destructive and item.exists():
                item.unlink(missing_ok=True)
                removed_files += 1
            continue

        retained.append(item)

    if destructive:
        # Clean up any now-empty directories left behind.
        _prune_empty_dirs(sandbox)

    logger.info(
        "Filter complete: kept %d files, removed %d dirs and %d files.",
        len(retained), removed_dirs, removed_files,
    )
    return retained


# ──────────────────────────────────────────────────────────────────────
# Internals
# ──────────────────────────────────────────────────────────────────────

def _in_ignored_directory(path: Path, root: Path) -> bool:
    """Return True if any ancestor of *path* (up to *root*) is in
    IGNORED_DIRS."""
    relative = path.relative_to(root)
    for part in relative.parts[:-1]:  # exclude the filename itself
        if part.lower() in _IGNORED_DIRS_LOWER:
            return True
    return False


def _should_ignore_file(path: Path) -> bool:
    """Decide whether a single file should be excluded."""
    name = path.name
    suffix = path.suffix.lower()

    # Exact filename match.
    if name in IGNORED_FILENAMES:
        return True

    # Extension-based exclusion.
    if suffix in IGNORED_EXTENSIONS:
        return True

    # Check for double extensions like ".min.js".
    double_suffix = "".join(path.suffixes[-2:]).lower() if len(path.suffixes) >= 2 else ""
    if double_suffix in IGNORED_EXTENSIONS:
        return True

    # Positive check: if the extension is known-good, keep it.
    if suffix in KEPT_EXTENSIONS:
        return False

    # For unknown extensions, fall back to MIME-type heuristic.
    mime, _ = mimetypes.guess_type(str(path))
    if mime:
        main_type = mime.split("/")[0]
        if main_type in ("image", "audio", "video", "application"):
            # "application/*" is a broad bucket; allow specific subtypes
            # that are text-like (JSON, XML, JavaScript).
            if mime in (
                "application/json",
                "application/xml",
                "application/javascript",
                "application/x-sh",
                "application/x-yaml",
            ):
                return False
            return True

    # Unknown extension and no MIME match → keep it (conservative).
    return False


def _prune_empty_dirs(root: Path) -> None:
    """Remove empty directories bottom-up."""
    for dirpath in sorted(root.rglob("*"), reverse=True):
        if dirpath.is_dir() and not any(dirpath.iterdir()):
            dirpath.rmdir()
