"""Agentic remediation planner for Compl-AI (Developer 4).

Orchestrates:
  inspect RunRecord findings -> prioritize by severity -> map to PISF 2026
  guidance -> mask source window -> request structured LLM fix -> pre-validate
  diff & syntax -> stage patch for human approval -> apply to workcopy ->
  rescan & compare before/after compliance.

Security controls (PRD FR-20..FR-24, SR-7, SR-11):
- Fails closed if LLM_API_KEY is missing (ConfigError -> API 503).
- Never modifies UPLOAD_DIR; operates strictly on WORKCOPIES_DIR.
- Human-in-the-loop: propose_patches() only proposes and stages; patches are
  never auto-applied without explicit approval.
- Caps total patches per run and skips symlink/oversized/already-patched targets.
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from backend.agent.llm import LLMError, LLMRateLimitError, PatchSuggestion, mask_code_for_llm, request_patch_suggestion
from backend.agent.patch import (
    PatchApplicationError,
    StagedPatch,
    apply_patch,
    build_masked_diff,
    compute_patched_text,
    stage_patches,
    validate_patched_content,
)
from backend.api.schemas import (
    Control,
    Finding,
    PatchProposal,
    PatchStatus,
    RunStatus,
    ScannerName,
    Severity,
)
from backend.compliance.mapper import ComplianceMapper, CompliancePolicyError
from backend.config import get_settings
from backend.scanners._fs import MAX_FILE_BYTES
from backend.storage.runs import RunRecord
from backend.utils.paths import resolve_within_sandbox
from backend.utils.security import ArchiveValidationError

logger = logging.getLogger(__name__)

MAX_PATCHES_PER_RUN = 40
CONTEXT_RADIUS_LINES = 15
MAX_NO_LINE_WINDOW = 60

_SEVERITY_ORDER: Dict[Severity, int] = {
    Severity.critical: 0,
    Severity.high: 1,
    Severity.medium: 2,
    Severity.low: 3,
    Severity.info: 4,
}


def _prioritize_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 99),
            f.file_path,
            f.line_number or 0,
            f.rule_id,
        ),
    )


_DEPENDENCY_EVIDENCE_RE = re.compile(
    r"^([A-Za-z0-9._-]{1,100})==([A-Za-z0-9.+!_-]{1,64});.*\bfix: ([0-9A-Za-z.+!_, -]{1,400})$"
)


def _version_key(version: str) -> Tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d{1,9}", version)[:4])


def _minimum_fixed_versions(findings: list[Finding]) -> str:
    """Lowest version of each package that clears all its advisories.

    Without this the model guesses, and may "upgrade" to a still-vulnerable
    release.
    """
    needed: Dict[str, str] = {}
    for finding in findings:
        match = _DEPENDENCY_EVIDENCE_RE.match(finding.evidence)
        if not match:
            continue
        name, current, fixes = match.groups()
        newer = [v.strip() for v in fixes.split(",")
                 if _version_key(v) > _version_key(current)]
        if not newer:
            continue
        lowest = min(newer, key=_version_key)
        if name not in needed or _version_key(lowest) > _version_key(needed[name]):
            needed[name] = lowest
    return ", ".join(f"{name}=={version}" for name, version in sorted(needed.items()))


def _control_for_finding(
    finding: Finding, mapper: Optional[ComplianceMapper]
) -> Optional[Control]:
    if mapper is None:
        return None
    for control in mapper.controls:
        for pattern in control.related_scanner_rules:
            if mapper._rule_matches(finding, pattern):
                return control
    return None


def _is_env_file(rel_path: str) -> bool:
    name = Path(rel_path).name.lower()
    return name.startswith(".env") or name.endswith(".env")


def _read_workcopy_file(rel_path: str, workcopy: Path) -> Optional[str]:
    try:
        target = resolve_within_sandbox(rel_path, workcopy)
    except ArchiveValidationError:
        return None
    try:
        info = os.lstat(target)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            return None
        raw = target.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def _extract_window(
    file_text: str, line_number: Optional[int]
) -> Tuple[str, int, int]:
    """Return (window_text, start_line_1based, end_line_1based)."""
    lines = file_text.splitlines()
    if not lines:
        return "", 1, 1
    if line_number is None:
        start = 1
        end = min(len(lines), MAX_NO_LINE_WINDOW)
    else:
        start = max(1, line_number - CONTEXT_RADIUS_LINES)
        end = min(len(lines), line_number + CONTEXT_RADIUS_LINES)
    window = "\n".join(lines[start - 1 : end])
    if file_text.endswith("\n") and end == len(lines):
        window += "\n"
    return window, start, end


def _overlaps(
    intervals: list[Tuple[int, int]], start: int, end: int
) -> bool:
    for a, b in intervals:
        if start <= b and end >= a:
            return True
    return False


def propose_patches(
    record: RunRecord,
    workcopy: Path,
    *,
    runs_dir: Optional[Path] = None,
    llm_fn: Optional[Callable[..., PatchSuggestion]] = None,
    max_patches: Optional[int] = None,
) -> List[PatchProposal]:
    """Generate and stage secret-masked remediation proposals for a scanned RunRecord.

    Findings of one file that share a PISF control and code window are fixed
    by a single patch; other overlapping findings wait for a later round.

    Called by POST /api/v1/runs/{run_id}/remediate.
    """
    if llm_fn is None:
        # Fail closed (ConfigError -> 503 in routes.py) before scanning/looping.
        get_settings().require_llm_key()
        llm_fn = request_patch_suggestion

    try:
        mapper: Optional[ComplianceMapper] = ComplianceMapper()
    except CompliancePolicyError:
        mapper = None

    active_file_rules: Set[Tuple[str, str]] = set()
    pending = [PatchStatus.proposed, PatchStatus.approved]
    if record.status == RunStatus.patch_applied:
        # Not rescanned yet, so the findings still list what was just fixed.
        # After a rescan, whatever remains is open again.
        pending.append(PatchStatus.applied)
    for existing in record.patches:
        if existing.status in pending:
            for rid in existing.rule_ids:
                active_file_rules.add((existing.file_path, rid))

    remaining_budget = max(0, MAX_PATCHES_PER_RUN - len(record.patches))
    if max_patches is not None:
        remaining_budget = min(remaining_budget, max_patches)
    if remaining_budget == 0:
        return []

    proposals: List[PatchProposal] = []
    staged: List[StagedPatch] = []
    used_windows_by_file: Dict[str, List[Tuple[int, int]]] = {}
    last_llm_error: Optional[LLMError] = None

    # A finding can survive its patch (a scanner may not recognise the fix).
    # Put those last so they do not keep taking the slot of untouched ones.
    patched = {(p.file_path, rule) for p in record.patches
               if p.status == PatchStatus.applied for rule in p.rule_ids}
    ordered = sorted(_prioritize_findings(record.findings),
                     key=lambda f: (f.file_path, f.rule_id) in patched)

    for finding in ordered:
        if len(proposals) >= remaining_budget:
            break
        if (finding.file_path, finding.rule_id) in active_file_rules:
            continue

        if _is_env_file(finding.file_path):
            continue  # .env values are never sent to an LLM

        file_text = _read_workcopy_file(finding.file_path, workcopy)
        if file_text is None:
            continue

        # Mask before windowing so a window cannot start inside a secret block.
        window_text, start_line, end_line = _extract_window(
            mask_code_for_llm(file_text), finding.line_number
        )
        if not window_text.strip():
            continue

        file_windows = used_windows_by_file.setdefault(finding.file_path, [])
        if _overlaps(file_windows, start_line, end_line):
            continue

        control = _control_for_finding(finding, mapper)
        rule_ids = [finding.rule_id]
        for other in record.findings:
            if (
                control is not None
                and other.file_path == finding.file_path
                and other.rule_id not in rule_ids
                and (other.file_path, other.rule_id) not in active_file_rules
                and start_line <= (other.line_number or 0) <= end_line
                and _control_for_finding(other, mapper) == control
            ):
                rule_ids.append(other.rule_id)
        guidance = control.remediation_guidance if control else None
        if finding.scanner == ScannerName.pip_audit:
            # One patch for the whole manifest.
            same_file = [f for f in record.findings
                         if f.scanner == ScannerName.pip_audit
                         and f.file_path == finding.file_path]
            rule_ids = list(dict.fromkeys(f.rule_id for f in same_file))[:50]
            minimum = _minimum_fixed_versions(same_file)
            if minimum:
                guidance = ("In one change, replace the line of each listed "
                            f"package with exactly: {minimum}")
        try:
            suggestion = llm_fn(
                file_path=finding.file_path,
                rule_ids=rule_ids,
                finding_title=finding.title,
                control_id=control.id if control else None,
                remediation_guidance=guidance,
                code_window=window_text,
                start_line=start_line,
            )
        except LLMRateLimitError as exc:
            last_llm_error = exc
            logger.warning("LLM rate limit reached; stopping with %d proposal(s)",
                           len(proposals))
            break  # further calls would fail the same way
        except LLMError as exc:
            last_llm_error = exc
            logger.warning(
                "Skipping finding %s due to LLM error: %s", finding.id, exc
            )
            continue

        masked_orig = mask_code_for_llm(suggestion.original_snippet)
        patch_id = f"p-{secrets.token_hex(6)}"
        candidate_staged = StagedPatch(
            patch_id=patch_id,
            file_path=finding.file_path,
            rule_ids=rule_ids,
            summary=suggestion.summary[:200],
            masked_original_snippet=masked_orig,
            replacement_snippet=suggestion.replacement_snippet,
            start_line=start_line,
            end_line=end_line,
            diff_preview="",
        )

        # Pre-validate that the patch matches uniquely and passes syntax/safety checks.
        try:
            new_text = compute_patched_text(file_text, candidate_staged)
            validate_patched_content(finding.file_path, new_text)
        except PatchApplicationError as exc:
            logger.warning(
                "Dropping unapplicable suggestion for %s: %s", finding.file_path, exc
            )
            continue

        diff_preview = build_masked_diff(finding.file_path, file_text, new_text)
        final_staged = candidate_staged.model_copy(
            update={"diff_preview": diff_preview}
        )
        staged.append(final_staged)
        proposals.append(
            PatchProposal(
                patch_id=patch_id,
                file_path=finding.file_path,
                rule_ids=rule_ids,
                summary=final_staged.summary,
                diff_preview=diff_preview,
            )
        )
        active_file_rules.update((finding.file_path, r) for r in rule_ids)
        file_windows.append((start_line, end_line))

    if staged:
        stage_patches(record.run_id, staged, runs_dir=runs_dir)
    elif last_llm_error is not None:
        raise last_llm_error  # do not report a provider outage as "nothing to fix"

    return proposals


class RemediationPlanner:
    """Object-oriented wrapper for direct/test orchestration of the remediation loop."""

    def __init__(
        self,
        *,
        runs_dir: Optional[Path] = None,
        llm_fn: Optional[Callable[..., PatchSuggestion]] = None,
    ) -> None:
        self.runs_dir = runs_dir
        self.llm_fn = llm_fn

    def propose(self, record: RunRecord, workcopy: Path) -> List[PatchProposal]:
        return propose_patches(
            record, workcopy, runs_dir=self.runs_dir, llm_fn=self.llm_fn
        )

    def apply_approved_patch(self, run_id: str, patch_id: str):
        """Approve, apply to the workcopy and update statuses in RunStore."""
        from backend.api.routes import approve_patch  # lazy: routes imports us

        return approve_patch(run_id, patch_id)

    def verify_with_rescan(self, run_id: str):
        """Rescan the workcopy; returns before/after comparison and scores."""
        from backend.api.routes import rescan_run  # lazy: routes imports us

        return rescan_run(run_id)

    def apply_approved(self, run_id: str, patch_id: str, workcopy: Path) -> None:
        apply_patch(run_id, patch_id, workcopy, runs_dir=self.runs_dir)
