"""Safe working-copy patch staging and application (Developer 4).

Security controls (PRD FR-22, SR-7, PISF 2026):
- NEVER touches UPLOAD_DIR; operates exclusively on WORKCOPIES_DIR working copies.
- Verifies target file containment via resolve_within_sandbox() and rejects
  symlinks or non-regular files via os.lstat().
- Stores staged patch payloads outside workcopy (in RUNS_DIR/patches/<run_id>.json)
  with secret-masked original snippets and diffs, atomic writes, and chmod 0600.
- Validates Python patches with ast.parse() + compile() before committing.
- Validates requirements*.txt patches against strict pinned-package syntax and
  blocks malicious pip flags (--index-url, --extra-index-url, -e, git+, URLs).
- Applies edits atomically and strips executable permissions.
"""

from __future__ import annotations

import ast
import builtins
import difflib
import json
import logging
import os
import re
import stat
from pathlib import Path
from typing import Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.agent.llm import mask_code_for_llm
from backend.api.schemas import PATCH_ID_PATTERN
from backend.config import get_settings
from backend.storage.runs import RUN_ID_RE
from backend.utils import paths
from backend.utils.paths import resolve_within_sandbox
from backend.utils.security import (
    ArchiveValidationError,
    strip_executable_permissions,
    verify_path_within_sandbox,
)

logger = logging.getLogger(__name__)

_PATCH_ID_RE = re.compile(PATCH_ID_PATTERN)
_PINNED_REQ_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9._,-]+\])?"
    r"==[A-Za-z0-9.+_!-]+(?:\s*;\s*[^\r\n]+)?$"
)
_FORBIDDEN_REQ_TOKENS = (
    "--index-url",
    "--extra-index-url",
    "--find-links",
    "--trusted-host",
    "-i ",
    "-f ",
    "-e ",
    "--editable",
    "git+",
    "hg+",
    "svn+",
    "bzr+",
    "http://",
    "https://",
    "file:",
)


class PatchApplicationError(RuntimeError):
    """Raised when a patch cannot be staged, validated, or safely applied."""


class StagedPatch(BaseModel):
    """Internal staged patch stored under RUNS_DIR/patches (never inside workcopy)."""

    model_config = ConfigDict(extra="forbid")

    patch_id: str = Field(pattern=PATCH_ID_PATTERN)
    file_path: str = Field(min_length=1, max_length=500)
    rule_ids: list[str] = Field(default_factory=list, max_length=50)
    summary: str = Field(default="", max_length=200)
    masked_original_snippet: str = Field(min_length=1, max_length=8000)
    replacement_snippet: str = Field(min_length=1, max_length=8000)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    diff_preview: str = Field(default="", max_length=20_000)


def _patches_root(runs_dir: Optional[Path] = None) -> Path:
    base = Path(runs_dir) if runs_dir is not None else get_settings().runs_dir
    return (base / "patches").resolve()


def _patches_file(run_id: str, runs_dir: Optional[Path] = None) -> Path:
    if not RUN_ID_RE.fullmatch(run_id or ""):
        raise PatchApplicationError("Invalid run_id for patch storage")
    root = _patches_root(runs_dir)
    candidate = (root / f"{run_id}.json").resolve()
    try:
        return verify_path_within_sandbox(candidate, root)
    except ArchiveValidationError as exc:
        raise PatchApplicationError("Invalid patch storage path") from exc


def stage_patches(
    run_id: str,
    patches: list[StagedPatch],
    runs_dir: Optional[Path] = None,
) -> None:
    """Persist staged patches atomically under RUNS_DIR/patches/<run_id>.json."""
    target = _patches_file(run_id, runs_dir)
    existing = load_staged_patches(run_id, runs_dir)
    for item in patches:
        existing[item.patch_id] = item
    payload = {pid: p.model_dump(mode="json") for pid, p in existing.items()}

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, target)


def load_staged_patches(
    run_id: str,
    runs_dir: Optional[Path] = None,
) -> Dict[str, StagedPatch]:
    target = _patches_file(run_id, runs_dir)
    if not target.is_file():
        return {}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PatchApplicationError("Staged patches could not be read") from exc
    if not isinstance(raw, dict):
        raise PatchApplicationError("Staged patches file is malformed")
    loaded: Dict[str, StagedPatch] = {}
    for pid, item in raw.items():
        try:
            loaded[pid] = StagedPatch.model_validate(item)
        except ValidationError as exc:
            raise PatchApplicationError("Staged patch entry is invalid") from exc
    return loaded


def delete_staged_patches(run_id: str, runs_dir: Optional[Path] = None) -> None:
    try:
        target = _patches_file(run_id, runs_dir)
    except PatchApplicationError:
        return
    try:
        target.unlink(missing_ok=True)
    except OSError:
        logger.warning("Could not delete staged patches for run %s", run_id)


def build_masked_diff(file_path: str, before_text: str, after_text: str) -> str:
    """Produce a secret-masked unified diff preview."""
    # Mask both sides first: masking the finished diff misses multi-line secrets.
    diff = "".join(
        difflib.unified_diff(
            mask_code_for_llm(before_text).splitlines(keepends=True),
            mask_code_for_llm(after_text).splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
    )
    return diff[:20_000]


def _is_requirements_filename(file_path: str) -> bool:
    name = Path(file_path).name.lower()
    return name.endswith(".txt") and "requirements" in name


def _unbound_names(source: str) -> set:
    """Names that are read somewhere but never imported, assigned or built in.

    Scope-blind on purpose: it only has to catch a patch that uses something
    the file never provides, such as ``json.loads`` without ``import json``.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    used: set = set()
    bound = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__package__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            (used if isinstance(node.ctx, ast.Load) else bound).add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == "*":
                    return set()  # anything could come from here
                bound.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
    return used - bound


def validate_patched_content(file_path: str, content: str) -> None:
    """Validate syntax/safety of patched content before writing to disk."""
    if file_path.lower().endswith(".py"):
        try:
            ast.parse(content, filename=file_path)
            compile(content, file_path, "exec")
        except SyntaxError as exc:
            raise PatchApplicationError(
                f"Patched Python file failed syntax check at line {exc.lineno}"
            ) from None
        return

    if _is_requirements_filename(file_path):
        for lineno, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            lowered = stripped.lower()
            if any(tok in lowered for tok in _FORBIDDEN_REQ_TOKENS):
                raise PatchApplicationError(
                    f"Forbidden directive in requirements patch at line {lineno}"
                )
            if "/" in stripped or "\\" in stripped or ".." in stripped:
                raise PatchApplicationError(
                    f"Path reference not allowed in requirements patch at line {lineno}"
                )
            # Strip trailing inline comment before pin check
            spec = stripped.split(" #", 1)[0].strip()
            if not _PINNED_REQ_RE.fullmatch(spec):
                raise PatchApplicationError(
                    f"Unpinned or invalid dependency spec at line {lineno}"
                )


def _find_line_span(
    file_lines: list[str],
    target_snippet_lines: list[str],
    hint_start: int,
    hint_end: int,
) -> Optional[tuple[int, int]]:
    """Locate target_snippet_lines inside file_lines using verbatim or masked comparison."""
    n = len(target_snippet_lines)
    if n == 0 or n > len(file_lines):
        return None

    # Mask the file as a whole so multi-line secrets match what the LLM saw.
    masked_file_lines = mask_code_for_llm("\n".join(file_lines)).split("\n")

    def _matches_at(idx: int) -> bool:
        raw_slice = file_lines[idx : idx + n]
        masked_slice = masked_file_lines[idx : idx + n]
        return raw_slice == target_snippet_lines or masked_slice == target_snippet_lines

    # 1. Prefer a match overlapping the expected finding window.
    lo = max(0, hint_start - 1)
    hi = min(len(file_lines) - n, max(0, hint_end - 1))
    for idx in range(lo, hi + 1):
        if _matches_at(idx):
            return idx, idx + n

    # 2. Fallback: unique match anywhere in the file.
    matches = [idx for idx in range(len(file_lines) - n + 1) if _matches_at(idx)]
    if len(matches) == 1:
        return matches[0], matches[0] + n
    return None


def compute_patched_text(file_text: str, staged: StagedPatch) -> str:
    """Compute updated file content by replacing the matched snippet safely."""
    if "[REDACTED" in staged.replacement_snippet:
        # Writing a mask placeholder back would destroy the real value.
        raise PatchApplicationError("Replacement contains a redaction placeholder")
    had_trailing_newline = file_text.endswith("\n")
    file_lines = file_text.splitlines()
    target_lines = staged.masked_original_snippet.splitlines()
    replacement_lines = staged.replacement_snippet.splitlines()

    span = _find_line_span(
        file_lines,
        target_lines,
        staged.start_line,
        staged.end_line,
    )
    if span is None:
        raise PatchApplicationError(
            "Target snippet could not be matched uniquely in working copy"
        )

    start_idx, end_idx = span
    updated_lines = file_lines[:start_idx] + replacement_lines + file_lines[end_idx:]
    updated = "\n".join(updated_lines)
    if had_trailing_newline or file_text == "":
        updated += "\n"
    if updated == file_text:
        raise PatchApplicationError("Patch produced no file modifications")
    if staged.file_path.lower().endswith(".py"):
        missing = _unbound_names(updated) - _unbound_names(file_text)
        if missing:
            raise PatchApplicationError(
                "Replacement uses a name that is never imported or defined: "
                + ", ".join(sorted(missing))[:200])
    return updated


def _ensure_not_upload_sandbox(workcopy: Path) -> None:
    resolved_wc = workcopy.resolve()
    upload_root = paths.sandbox_root()
    try:
        common = Path(os.path.commonpath([resolved_wc, upload_root]))
    except ValueError:
        common = None
    if common == upload_root:
        raise PatchApplicationError(
            "Refusing to apply patch inside original UPLOAD_DIR sandbox"
        )


def _ensure_no_symlink_components(workcopy: Path, rel_path: str) -> None:
    rel = rel_path.replace("\\", "/")
    if rel.startswith("/") or ":" in rel or ".." in rel.split("/"):
        raise PatchApplicationError("Patch target escapes working copy")
    cur = workcopy
    for part in rel.split("/"):
        if not part or part == ".":
            continue
        cur = cur / part
        try:
            info = os.lstat(cur)
        except FileNotFoundError:
            raise PatchApplicationError("Target file does not exist in working copy") from None
        except OSError as exc:
            raise PatchApplicationError("Target file could not be inspected") from exc
        if stat.S_ISLNK(info.st_mode):
            raise PatchApplicationError("Refusing to patch symlink or traverse symlink directory")


def _ensure_regular_file(target: Path) -> None:
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        raise PatchApplicationError("Target file does not exist in working copy") from None
    except OSError as exc:
        raise PatchApplicationError("Target file could not be inspected") from exc
    if not stat.S_ISREG(info.st_mode):
        raise PatchApplicationError("Refusing to patch symlink or non-regular file")


def apply_patch(
    run_id: str,
    patch_id: str,
    workcopy: Path,
    *,
    runs_dir: Optional[Path] = None,
) -> None:
    """Apply a staged patch strictly inside workcopy (SR-7).

    Raises PatchApplicationError on any validation, containment, or syntax failure.
    """
    if not _PATCH_ID_RE.fullmatch(patch_id or ""):
        raise PatchApplicationError("Invalid patch_id")
    if not workcopy.is_dir():
        raise PatchApplicationError("Working copy directory does not exist")
    _ensure_not_upload_sandbox(workcopy)

    staged_map = load_staged_patches(run_id, runs_dir=runs_dir)
    staged = staged_map.get(patch_id)
    if staged is None:
        raise PatchApplicationError(f"Staged patch '{patch_id}' not found")

    try:
        target = resolve_within_sandbox(staged.file_path, workcopy)
    except ArchiveValidationError as exc:
        raise PatchApplicationError("Patch target escapes working copy") from exc

    _ensure_no_symlink_components(workcopy, staged.file_path)
    _ensure_regular_file(target)

    raw = target.read_bytes()
    newline = "\r\n" if b"\r\n" in raw else "\n"
    original_text = target.read_text(encoding="utf-8")
    new_text = compute_patched_text(original_text, staged)
    validate_patched_content(staged.file_path, new_text)

    tmp = target.with_name(f".{target.name}.{patch_id}.tmp")
    try:
        tmp.write_text(new_text, encoding="utf-8", newline=newline)
        strip_executable_permissions(tmp)
        os.replace(tmp, target)
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        raise PatchApplicationError("Failed to write patched file atomically") from exc
