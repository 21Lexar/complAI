"""
backend/ingestion/project_map.py
================================
Hierarchical project-tree generator for Compl-AI.

Owner  : Member 2 (Ingestion & SAST)
PRD refs: FR-4, G1
SSD concepts:
    - Week 3 – Defense in depth (paths re-verified before inclusion)

After extraction and filtering, this module builds a JSON-serialisable
tree of the remaining project files.  The tree is consumed by:
    * The Streamlit dashboard (Member 4) for the file-tree view.
    * The compliance engine (Member 1) for file-location evidence.

Every path in the tree is expressed relative to the sandbox root using
forward slashes, so the output is portable and does not leak the host
filesystem layout.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.utils.paths import relative_to_sandbox

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────
# Data structures
# ──────────────────────────────────────────────────────────────────────

def _new_dir_node(name: str, rel_path: str) -> Dict[str, Any]:
    """Create a directory node for the tree."""
    return {
        "name": name,
        "type": "directory",
        "path": rel_path,
        "children": [],
    }


def _new_file_node(name: str, rel_path: str, size: int) -> Dict[str, Any]:
    """Create a file node for the tree."""
    return {
        "name": name,
        "type": "file",
        "path": rel_path,
        "size_bytes": size,
    }


# ──────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────

def build_project_tree(
    sandbox: Path,
    file_list: Optional[List[Path]] = None,
) -> Dict[str, Any]:
    """Build a hierarchical tree of the project inside *sandbox*.

    Parameters
    ----------
    sandbox:
        Root directory of the extracted (and filtered) project.
    file_list:
        Optional pre-computed list of retained file paths (e.g. from
        ``file_filter.filter_project``).  If ``None``, the tree is
        built by walking *sandbox* directly.

    Returns
    -------
    dict
        A nested dictionary representing the project structure::

            {
                "name": "<root-dir-name>",
                "type": "directory",
                "path": ".",
                "children": [ ... ],
                "stats": {
                    "total_files": int,
                    "total_dirs": int,
                    "total_size_bytes": int,
                }
            }
    """
    sandbox = sandbox.resolve()

    if file_list is None:
        file_list = sorted(
            p for p in sandbox.rglob("*") if p.is_file()
        )

    root = _new_dir_node(sandbox.name, ".")
    total_files = 0
    total_size = 0

    for file_path in file_list:
        rel = relative_to_sandbox(file_path, sandbox)
        parts = rel.split("/")
        size = file_path.stat().st_size

        # Navigate / create intermediate directory nodes.
        current = root
        for i, part in enumerate(parts[:-1]):
            dir_rel = "/".join(parts[: i + 1])
            child = _find_child(current, part)
            if child is None:
                child = _new_dir_node(part, dir_rel)
                current["children"].append(child)
            current = child

        # Add the file node.
        file_node = _new_file_node(parts[-1], rel, size)
        current["children"].append(file_node)
        total_files += 1
        total_size += size

    # Sort children alphabetically at every level (dirs first).
    _sort_tree(root)

    # Count directories.
    total_dirs = _count_dirs(root)

    root["stats"] = {
        "total_files": total_files,
        "total_dirs": total_dirs,
        "total_size_bytes": total_size,
    }

    logger.info(
        "Project tree built: %d files, %d dirs, %s bytes",
        total_files, total_dirs, f"{total_size:,}",
    )
    return root


def flatten_file_list(sandbox: Path) -> List[str]:
    """Return a flat list of POSIX-style relative paths for every file
    in *sandbox*.

    Useful for scanners that need a simple file list rather than a tree.
    """
    sandbox = sandbox.resolve()
    return sorted(
        relative_to_sandbox(p, sandbox)
        for p in sandbox.rglob("*")
        if p.is_file()
    )


# ──────────────────────────────────────────────────────────────────────
# Pretty-printing (for CLI / debug output)
# ──────────────────────────────────────────────────────────────────────

def format_tree_as_text(node: Dict[str, Any], prefix: str = "") -> str:
    """Render a tree node as an indented text string (like ``tree``).

    Example output::

        myproject/
        ├── backend/
        │   ├── main.py
        │   └── config.py
        └── tests/
            └── test_main.py
    """
    lines: List[str] = []
    _format_node(node, prefix, lines, is_last=True, is_root=True)
    return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────
# Internals
# ──────────────────────────────────────────────────────────────────────

def _find_child(
    parent: Dict[str, Any], name: str
) -> Optional[Dict[str, Any]]:
    """Find a direct child node by name."""
    for child in parent.get("children", []):
        if child["name"] == name:
            return child
    return None


def _sort_tree(node: Dict[str, Any]) -> None:
    """Recursively sort children: directories first, then files, both
    alphabetically."""
    children = node.get("children", [])
    children.sort(key=lambda c: (c["type"] != "directory", c["name"].lower()))
    for child in children:
        if child["type"] == "directory":
            _sort_tree(child)


def _count_dirs(node: Dict[str, Any]) -> int:
    """Count directory nodes (excluding the root)."""
    count = 0
    for child in node.get("children", []):
        if child["type"] == "directory":
            count += 1
            count += _count_dirs(child)
    return count


def _format_node(
    node: Dict[str, Any],
    prefix: str,
    lines: List[str],
    is_last: bool,
    is_root: bool,
) -> None:
    """Recursively format a tree node into text lines."""
    if is_root:
        lines.append(f"{node['name']}/")
    else:
        connector = "└── " if is_last else "├── "
        suffix = "/" if node["type"] == "directory" else ""
        lines.append(f"{prefix}{connector}{node['name']}{suffix}")

    children = node.get("children", [])
    for i, child in enumerate(children):
        if is_root:
            child_prefix = ""
        else:
            child_prefix = prefix + ("    " if is_last else "│   ")
        _format_node(
            child, child_prefix, lines,
            is_last=(i == len(children) - 1),
            is_root=False,
        )
