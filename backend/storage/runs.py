"""Run metadata storage.

One run = one analyzed project, from upload to before/after comparison.
Each run is a single JSON file under the configured RUNS_DIR, named by the
run id. The record holds: run id, timestamps, status, findings, scanner
errors, proposed patches and the before/after comparison.

Design choices tied to the course requirements:
- Privacy by design: scanners already mask secret values in evidence, and
  patch records store metadata only (no raw diffs, which could contain a
  secret literal). Models forbid extra fields, so nothing sneaks in.
- Untrusted run ids: an id must be 32 hex chars and the resolved path must
  stay inside RUNS_DIR, so a crafted id cannot read outside the store.
- Defensive IO: writes go to a temp file then os.replace (atomic), so a
  crash never leaves a half-written run; the file is chmod 0600 where the
  OS supports it.
"""
import logging
import os
import re
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

# Run/patch models are defined in schemas.py (single source of truth, no
# circular import with the API response models) and re-exported here so
# existing `from backend.storage.runs import ...` imports keep working.
from backend.api.schemas import (  # noqa: F401  (re-exported)
    ComplianceSummary,
    Finding,
    FindingComparison,
    PatchRecord,
    PatchStatus,
    RunStatus,
    ScannerError,
    ScannerRunStatus,
)

logger = logging.getLogger(__name__)

RUN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_PROJECT_NAME_CHARS = 100
MAX_RUN_FILES = 10_000
ARTIFACT_NAMES = frozenset({"report.json", "tree.json", "baseline_report.json",
                            "patch_previews.json"})


class RunNotFound(Exception):
    """Raised when a run id has no stored record (or is malformed)."""


class PatchNotFound(Exception):
    """Raised when a patch id is not present on a run."""


class RunStorageError(Exception):
    """Raised when a run record cannot be read or written."""


class RunRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    project_name: str
    status: RunStatus = RunStatus.created
    created_at: datetime
    updated_at: datetime
    findings: list[Finding] = Field(default_factory=list)
    errors: list[ScannerError] = Field(default_factory=list)
    patches: list[PatchRecord] = Field(default_factory=list)
    baseline_findings: Optional[list[Finding]] = None
    comparison: Optional[FindingComparison] = None
    # Added for the run lifecycle API; defaults keep older run files loadable.
    scanner_statuses: list[ScannerRunStatus] = Field(default_factory=list)
    project_tree: Optional[Dict[str, Any]] = None
    compliance_summary: Optional[ComplianceSummary] = None
    baseline_compliance_summary: Optional[ComplianceSummary] = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _safe_project_name(name: str) -> str:
    base = Path(name or "").name
    cleaned = "".join(ch for ch in base if ch.isprintable()).strip()
    return cleaned[:MAX_PROJECT_NAME_CHARS] or "project"


def _fingerprint(finding: Finding) -> tuple:
    """What a finding is, independent of which line it is on."""
    code = finding.evidence
    # Bandit evidence is a numbered snippet: keep only the flagged line.
    flagged = re.search(rf"(?m)^{finding.line_number} (.*)$", code)
    if flagged:
        code = flagged.group(1)
    return (finding.scanner, finding.rule_id, finding.file_path, code.strip())


def compare_findings(before: list, after: list) -> FindingComparison:
    """Diff two finding lists (deterministic, sorted).

    Ids include the line number, and a patch moves the lines below it. A
    finding whose id changed but whose rule, file and code did not is the same
    finding: it is listed as unchanged under its new id.
    """
    before_ids = {f.id for f in before}
    after_ids = {f.id for f in after}
    moved_from: dict = {}
    for finding in sorted(before, key=lambda f: (f.line_number or 0, f.id)):
        if finding.id not in after_ids:
            moved_from.setdefault(_fingerprint(finding), []).append(finding.id)
    unchanged = before_ids & after_ids
    moved_new: set = set()
    moved_old: set = set()
    for finding in sorted(after, key=lambda f: (f.line_number or 0, f.id)):
        key = _fingerprint(finding)
        if finding.id not in before_ids and moved_from.get(key):
            moved_old.add(moved_from[key].pop(0))
            moved_new.add(finding.id)
    return FindingComparison(
        resolved=sorted(before_ids - after_ids - moved_old),
        introduced=sorted(after_ids - before_ids - moved_new),
        unchanged=sorted(unchanged | moved_new),
    )


class RunStore:
    """JSON-file run store. The directory is injected for testability."""

    def __init__(self, runs_dir: Path) -> None:
        self._dir = Path(runs_dir)
        self._lock = threading.Lock()

    @property
    def runs_dir(self) -> Path:
        return self._dir

    def create(self, project_name: str) -> RunRecord:
        now = _now()
        record = RunRecord(
            run_id=uuid.uuid4().hex,
            project_name=_safe_project_name(project_name),
            status=RunStatus.created,
            created_at=now,
            updated_at=now,
        )
        return self._reload_saved(record)

    def path_for(self, run_id: str) -> Path:
        if not RUN_ID_RE.fullmatch(run_id or ""):
            raise RunNotFound("Run id is not valid")
        path = (self._dir / f"{run_id}.json")
        resolved = path.resolve()
        if self._dir.resolve() != resolved.parent:
            raise RunNotFound("Run id is not valid")
        return path

    def save(self, record: RunRecord) -> Path:
        path = self.path_for(record.run_id)
        stored = record.model_copy(update={"updated_at": _now()})
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            blob = stored.model_dump_json(indent=2)
            tmp = path.with_name(path.name + ".tmp")
            with self._lock:
                tmp.write_text(blob, encoding="utf-8")
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, path)
        except OSError as exc:
            logger.exception("Could not write run %s", record.run_id)
            raise RunStorageError("Run metadata could not be saved") from exc
        return path

    def load(self, run_id: str) -> RunRecord:
        path = self.path_for(run_id)
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise RunNotFound("Run not found") from None
        except OSError as exc:
            logger.exception("Could not read run %s", run_id)
            raise RunStorageError("Run metadata could not be read") from exc
        try:
            return RunRecord.model_validate_json(raw)
        except ValidationError:
            logger.warning("Run %s is corrupt", run_id)
            raise RunStorageError("Run metadata is corrupt") from None

    def exists(self, run_id: str) -> bool:
        try:
            return self.path_for(run_id).is_file()
        except RunNotFound:
            return False

    def list_runs(self) -> list:
        if not self._dir.is_dir():
            return []
        records: list = []
        for path in sorted(self._dir.glob("*.json")):
            if len(records) >= MAX_RUN_FILES:
                break
            try:
                record = RunRecord.model_validate_json(
                    path.read_text(encoding="utf-8"))
            except (OSError, ValidationError):
                logger.warning("Skipping unreadable run file %s", path.name)
                continue
            records.append(record)
        records.sort(key=lambda r: r.created_at, reverse=True)
        return records

    def apply_scan(self, run_id: str, findings: list,
                   errors: list, *,
                   scanner_statuses: Optional[list] = None,
                   compliance_summary: Optional[ComplianceSummary] = None,
                   ) -> RunRecord:
        """Record a scan result; first scan fixes the baseline for before/after.

        The compliance baseline is fixed the same way: the summary of the
        first scan becomes baseline_compliance_summary.
        """
        record = self.load(run_id)
        first_scan = record.baseline_findings is None
        if first_scan:
            record.baseline_findings = list(findings)
        record.findings = list(findings)
        record.errors = list(errors)
        record.comparison = compare_findings(record.baseline_findings,
                                             record.findings)
        if scanner_statuses is not None:
            record.scanner_statuses = list(scanner_statuses)
        if compliance_summary is not None:
            record.compliance_summary = compliance_summary
            if record.baseline_compliance_summary is None:
                record.baseline_compliance_summary = compliance_summary
        record.status = RunStatus.scanned if first_scan else RunStatus.rescanned
        return self._reload_saved(record)

    def set_project_tree(self, run_id: str,
                         tree: Optional[Dict[str, Any]]) -> RunRecord:
        record = self.load(run_id)
        record.project_tree = tree
        return self._reload_saved(record)

    def set_status(self, run_id: str, status: RunStatus) -> RunRecord:
        record = self.load(run_id)
        record.status = status
        return self._reload_saved(record)

    def delete(self, run_id: str) -> None:
        """Remove a run record. Raises RunNotFound if it does not exist."""
        path = self.path_for(run_id)
        try:
            with self._lock:
                path.unlink()
        except FileNotFoundError:
            raise RunNotFound("Run not found") from None
        except OSError as exc:
            logger.exception("Could not delete run %s", run_id)
            raise RunStorageError("Run metadata could not be deleted") from exc

    def _reload_saved(self, record: RunRecord) -> RunRecord:
        self.save(record)
        return self.load(record.run_id)

    # ------------------------------------------------- per-run artifacts
    def artifact_path(self, run_id: str, name: str) -> Path:
        """RUNS_DIR/<run_id>_meta/<name>, for a fixed set of file names."""
        if name not in ARTIFACT_NAMES:
            raise RunStorageError("Unknown run artifact")
        record_path = self.path_for(run_id)  # validates the run id
        directory = record_path.with_name(f"{run_id}_meta")
        path = directory / name
        if directory.is_symlink() or path.is_symlink():
            raise RunStorageError("Run artifact location is not safe")
        return path

    def save_artifact(self, run_id: str, name: str, content: str) -> Path:
        """Atomically write one artifact (0600). Content must already be masked."""
        path = self.artifact_path(run_id, name)
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = path.with_name(path.name + ".tmp")
            with self._lock:
                tmp.write_text(content, encoding="utf-8")
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, path)
        except OSError as exc:
            logger.exception("Could not write artifact for run %s", run_id)
            raise RunStorageError("Run artifact could not be saved") from exc
        return path

    def load_artifact(self, run_id: str, name: str) -> Optional[str]:
        try:
            return self.artifact_path(run_id, name).read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RunStorageError("Run artifact could not be read") from exc

    def delete_artifacts(self, run_id: str) -> None:
        directory = self.path_for(run_id).with_name(f"{run_id}_meta")
        try:
            if directory.is_symlink():
                directory.unlink()
            elif directory.is_dir():
                shutil.rmtree(directory)
        except OSError as exc:
            raise RunStorageError("Run artifacts could not be deleted") from exc

    def add_patch(self, run_id: str, patch: PatchRecord) -> RunRecord:
        record = self.load(run_id)
        record.patches.append(patch)
        return self._reload_saved(record)

    def set_patch_status(self, run_id: str, patch_id: str,
                         status: PatchStatus,
                         applied_at: Optional[datetime] = None) -> RunRecord:
        record = self.load(run_id)
        for patch in record.patches:
            if patch.patch_id == patch_id:
                patch.status = status
                if applied_at is not None:
                    patch.applied_at = applied_at
                return self._reload_saved(record)
        raise PatchNotFound("Patch not found")


def get_run_store() -> RunStore:
    from backend.config import get_settings

    return RunStore(get_settings().runs_dir)
