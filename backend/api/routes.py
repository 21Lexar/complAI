"""API routes: upload, stateless scan, and the stateful run lifecycle.

Endpoints (all under /api/v1):

  Stateless (kept for compatibility)
  - POST   /projects                         store an uploaded ZIP, return an id
  - POST   /scans                            extract + run the 5 scanners, return
                                             raw (masked) findings; nothing kept
  Run lifecycle (backed by RunStore)
  - POST   /runs                             upload -> ingest -> scan -> assess
  - GET    /runs                             list runs (newest first)
  - GET    /runs/{run_id}                    full run state
  - GET    /runs/{run_id}/report             ?format=json|markdown
  - POST   /runs/{run_id}/remediate          ask the agent for patch proposals
  - POST   /runs/{run_id}/patches/{id}/approve   approve + apply to working copy
  - POST   /runs/{run_id}/patches/{id}/reject
  - POST   /runs/{run_id}/rescan             rescan working copy, re-assess
  - DELETE /runs/{run_id}                    remove record, files and reports

Security notes:
- Uploads are untrusted: size is capped twice (BodySizeLimitMiddleware in
  main.py while the body streams in, then here on the stored file), only
  real ZIPs are accepted (magic bytes), and the client filename is never
  used for a path, only echoed back as a display name.
- Run ids are validated by RunStore (32 hex chars + containment) before any
  path is built from them, so a crafted id gives 404, never a file access.
- Endpoints are plain `def`: FastAPI runs them in a worker thread, so a
  long scan never blocks the event loop. A per-run lock rejects concurrent
  mutations of one run with 409 instead of racing on its files.
- Fail closed: a scanner that fails is recorded as FAILED and every
  control that depends on it becomes MANUAL_REVIEW (never PASS); a broken
  policy file stops the run (503).
- Audit: security-relevant events go to RUNS_DIR/audit.log (masked JSON).
- Secrets: findings are masked again on the way out (defense in depth);
  patch previews are masked and never persisted.

Cross-module seams (one function each, lazily imported, so this module
works before the other members' code lands and fails closed with 503):
- _ingest_project   -> Developer 2: backend.ingestion.upload.ingest_project
- _agent_propose    -> Developer 4: backend.agent.planner.propose_patches
- _agent_apply      -> Developer 4: backend.agent.patch.apply_patch
"""
import json
import logging
import shutil
import tempfile
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Literal, Optional, Tuple

from fastapi import APIRouter, File, HTTPException, Query, Response, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError

from backend.agent.llm import LLMRateLimitError
from backend.api.schemas import (
    ComplianceReport,
    ComplianceSummary,
    DeleteRunResponse,
    Finding,
    PatchDecisionResponse,
    PatchProposal,
    PatchProposalView,
    PatchRecord,
    PatchStatus,
    RemediateRequest,
    RemediationResponse,
    RescanResponse,
    RunDetailResponse,
    RunStatus,
    RunSummaryResponse,
    ScannerExecutionStatus,
    ScannerRunStatus,
    ScanResult,
)
from backend.compliance.engine import ComplianceEngine
from backend.compliance.mapper import ComplianceMapper, CompliancePolicyError
from backend.compliance.report import (
    ReportGenerator,
    ReportStorageError,
    load_report,
    mask_sensitive_content,
    report_path_for,
    save_report_artifacts,
)
from backend.config import ConfigError, get_settings
from backend.scanners.base import run_scanner
from backend.scanners.config_checks import ConfigScanner
from backend.scanners.dependencies import DependencyScanner
from backend.scanners.sast import BanditScanner, SemgrepScanner
from backend.scanners.secrets import SecretsScanner
from backend.storage.runs import (
    PatchNotFound,
    RunNotFound,
    RunRecord,
    RunStorageError,
    RunStore,
    compare_findings,
    get_run_store,
)
from backend.utils import paths
from backend.utils.audit_log import audit
from backend.utils.security import (
    ArchiveValidationError,
    verify_path_within_sandbox,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["scan"])

# Plain integers: the Starlette constant names changed across versions
# (HTTP_413_REQUEST_ENTITY_TOO_LARGE -> HTTP_413_CONTENT_TOO_LARGE, ...)
# and requirements.txt allows both old and new releases.
HTTP_200 = 200
HTTP_201 = 201
HTTP_400 = 400
HTTP_404 = 404
HTTP_409 = 409
HTTP_413 = 413
HTTP_415 = 415
HTTP_422 = 422
HTTP_429 = 429
HTTP_500 = 500
HTTP_503 = 503

ZIP_MAGIC = b"PK\x03\x04"
UPLOAD_CHUNK = 1024 * 1024
MAX_FILENAME_CHARS = 100
MAX_PROPOSALS_PER_CALL = 50
MAX_LIST_LIMIT = 500
MAX_EVIDENCE_CHARS = 500  # Finding.evidence max_length
MAX_PREVIEW_CHARS = 20_000

EXTRACTION_UNAVAILABLE = "Project extraction is not available"
ARCHIVE_REJECTED = "The archive could not be processed"
NOT_A_ZIP = "Only ZIP archives are supported"
TOO_LARGE = "Uploaded archive exceeds the size limit"
EMPTY_UPLOAD = "Uploaded archive is empty"
RUN_NOT_FOUND = "Run not found"
PATCH_NOT_FOUND = "Patch not found"
REPORT_NOT_FOUND = "Report not found"
RUN_BUSY = "Run is busy with another operation"
RUN_NOT_SCANNED = "Run has not been scanned yet"
RUN_FILES_GONE = "Run files are no longer available"
POLICY_UNAVAILABLE = "Compliance policy is unavailable"
STORAGE_FAILED = "Run data could not be stored"
REMEDIATION_UNAVAILABLE = "Remediation is not available"
REMEDIATION_FAILED = "Remediation could not be completed"
RATE_LIMITED = "The LLM provider's rate limit is reached. Try again later."
PATCH_NOT_PENDING = "Patch is not awaiting a decision"

# (scanner_id, class). scanner_id disambiguates the two classes that share
# ScannerName.custom so the UI can show per-scanner health.
SCANNERS: Tuple[Tuple[str, type], ...] = (
    ("secrets", SecretsScanner),
    ("config", ConfigScanner),
    ("dependencies", DependencyScanner),
    ("bandit", BanditScanner),
    ("semgrep", SemgrepScanner),
)
SCANNER_CLASSES = tuple(cls for _, cls in SCANNERS)  # backward compatible


class UploadResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    upload_id: str
    filename: str
    size_bytes: int


# ──────────────────────────────────────────────────────────────────────
# Upload helpers
# ──────────────────────────────────────────────────────────────────────

def _safe_name(filename: Optional[str]) -> str:
    base = Path((filename or "").replace("\\", "/")).name
    cleaned = "".join(ch for ch in base if ch.isprintable()).strip()
    return cleaned[:MAX_FILENAME_CHARS] or "upload.zip"


def _read_limited(file: UploadFile, limit: int) -> bytes:
    """Read the uploaded file in chunks, stopping as soon as limit is passed."""
    chunks: list = []
    total = 0
    while True:
        chunk = file.file.read(UPLOAD_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise HTTPException(HTTP_413, TOO_LARGE)
        chunks.append(chunk)
    if total == 0:
        raise HTTPException(HTTP_400, EMPTY_UPLOAD)
    return b"".join(chunks)


def _require_zip(data: bytes) -> None:
    if not data.startswith(ZIP_MAGIC):
        raise HTTPException(HTTP_415, NOT_A_ZIP)


def _read_upload(file: UploadFile) -> bytes:
    try:
        data = _read_limited(file, get_settings().max_upload_bytes)
        _require_zip(data)
    except HTTPException as exc:
        audit("upload_rejected", reason=exc.detail, filename=file.filename or "")
        raise
    return data


# ──────────────────────────────────────────────────────────────────────
# Seams to other members' modules
# ──────────────────────────────────────────────────────────────────────

def _extract_project(archive_path: Path) -> Path:
    """Stateless extraction for POST /scans (random sandbox name)."""
    from backend.ingestion.upload import receive_and_extract

    return receive_and_extract(archive_path)


def _ingest_project(archive_path: Path,
                    run_id: str) -> Tuple[Path, Optional[Dict[str, Any]]]:
    """Extract, filter and map a project. Returns (sandbox, project_tree).

    Uses Developer 2's single entrypoint
    ``ingest_project(archive_path, run_id) -> (sandbox_path, project_tree)``
    when it exists; until then composes the same three steps from the
    functions already in the ingestion package.
    """
    try:
        from backend.ingestion.upload import ingest_project
    except ImportError:
        ingest_project = None
    if ingest_project is not None:
        return ingest_project(archive_path, run_id)

    from backend.ingestion.file_filter import filter_project
    from backend.ingestion.project_map import build_project_tree
    from backend.ingestion.upload import receive_and_extract

    sandbox = receive_and_extract(archive_path, run_id=run_id)
    try:
        kept = filter_project(sandbox, destructive=True)
        tree = build_project_tree(sandbox, kept)
    except Exception:
        shutil.rmtree(sandbox, ignore_errors=True)
        raise
    return sandbox, tree


def _agent_propose(record: RunRecord, workcopy: Path,
                   **options: int) -> List[PatchProposal]:
    """Developer 4: ``propose_patches(record, workcopy) -> list[PatchProposal]``.

    The agent keeps the patch bodies itself (keyed by patch_id); only
    metadata is stored in RunStore.
    """
    from backend.agent.planner import propose_patches

    return propose_patches(record, workcopy, **options)


def _agent_apply(run_id: str, patch_id: str, workcopy: Path) -> None:
    """Developer 4: ``apply_patch(run_id, patch_id, workcopy) -> None``.

    Must only touch files inside ``workcopy`` and raise on any failure.
    """
    from backend.agent.patch import apply_patch

    apply_patch(run_id, patch_id, workcopy)


# ──────────────────────────────────────────────────────────────────────
# Run file locations (derived from the validated run id, never stored)
# ──────────────────────────────────────────────────────────────────────

def _sandbox_path(run_id: str) -> Path:
    return paths.get_sandbox(run_id)


def _workcopy_path(run_id: str) -> Path:
    return paths.get_workcopy(run_id)


def _remove_tree(path: Path, root: Path) -> None:
    """rmtree a directory only if it is strictly inside root."""
    root = root.resolve()
    target = verify_path_within_sandbox(path, root)
    if target == root:
        raise ArchiveValidationError("Refusing to delete a storage root")
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)


def _ensure_workcopy(run_id: str) -> Path:
    """Return the run's working copy, creating it from the sandbox once.

    create_workcopy() replaces an existing copy, so it is only called when
    no copy exists yet: applied patches are never thrown away.
    """
    workcopy = _workcopy_path(run_id)
    if workcopy.is_dir():
        return workcopy
    sandbox = _sandbox_path(run_id)
    if not sandbox.is_dir():
        raise HTTPException(HTTP_409, RUN_FILES_GONE)
    return paths.create_workcopy(sandbox)


# ──────────────────────────────────────────────────────────────────────
# Per-run locking
# ──────────────────────────────────────────────────────────────────────

_locks_guard = threading.Lock()
_run_locks: Dict[str, threading.Lock] = {}


@contextmanager
def _run_lock(run_id: str) -> Iterator[None]:
    with _locks_guard:
        lock = _run_locks.setdefault(run_id, threading.Lock())
    if not lock.acquire(blocking=False):
        raise HTTPException(HTTP_409, RUN_BUSY)
    try:
        yield
    finally:
        lock.release()


def _forget_lock(run_id: str) -> None:
    with _locks_guard:
        _run_locks.pop(run_id, None)


# ──────────────────────────────────────────────────────────────────────
# Scanning and assessment
# ──────────────────────────────────────────────────────────────────────

def _safe_message(message: str, project_dir: Path) -> str:
    """Scanner messages go to users: hide host paths and mask secrets."""
    for raw in {str(project_dir), str(project_dir.resolve())}:
        message = message.replace(raw, "<project>")
    return mask_sensitive_content(message)[:300]


def _sanitized_finding(finding: Finding) -> Finding:
    """Mask secrets in every free-text field before a finding is stored or
    returned. Scanners mask their own evidence, but not uniformly (e.g.
    Bandit B105 puts the password in the *title*, and short values survive
    sast.py's evidence masking), so the API boundary enforces the invariant
    for all scanners. id/rule_id/path/line are untouched, so finding ids and
    the before/after comparison are unaffected."""
    title = mask_sensitive_content(finding.title)[:200] or "Finding"
    evidence = mask_sensitive_content(finding.evidence)[:MAX_EVIDENCE_CHARS]
    if title == finding.title and evidence == finding.evidence:
        return finding
    return finding.model_copy(update={"title": title, "evidence": evidence})


def _scan(project_dir: Path,
          timeout_seconds: int) -> Tuple[ScanResult, List[ScannerRunStatus]]:
    """Run every scanner; derive a real execution status for each one."""
    findings: list = []
    errors: list = []
    statuses: List[ScannerRunStatus] = []
    for scanner_id, scanner_class in SCANNERS:
        scanner = scanner_class(timeout_seconds=timeout_seconds)
        result = run_scanner(scanner, project_dir)
        findings.extend(_sanitized_finding(f) for f in result.findings)
        errors.extend(result.errors)
        failed = bool(result.errors)
        statuses.append(ScannerRunStatus(
            scanner_id=scanner_id,
            scanner=scanner.name,
            status=(ScannerExecutionStatus.FAILED if failed
                    else ScannerExecutionStatus.COMPLETED),
            finding_count=len(result.findings),
            message=(_safe_message(result.errors[0].message, project_dir)
                     if failed else None),
        ))
    return ScanResult(findings=findings, errors=errors), statuses


def _run_scanners(project_dir: Path, timeout_seconds: int) -> ScanResult:
    """Backward-compatible wrapper used by POST /scans."""
    return _scan(project_dir, timeout_seconds)[0]


def engine_scanner_statuses(
    statuses: List[ScannerRunStatus],
) -> Dict[str, ScannerExecutionStatus]:
    """Aggregate per-class statuses into the per-ScannerName map the
    compliance engine expects. Fail closed: if any class of a ScannerName
    did not complete, that ScannerName is not COMPLETED."""
    aggregated: Dict[str, ScannerExecutionStatus] = {}
    for item in statuses:
        key = item.scanner.value
        if item.status != ScannerExecutionStatus.COMPLETED:
            aggregated[key] = item.status
        else:
            aggregated.setdefault(key, ScannerExecutionStatus.COMPLETED)
    return aggregated


def _assess(run_id: str, project_name: str, findings: List[Finding],
            statuses: List[ScannerRunStatus],
            previous_summary: Optional[ComplianceSummary],
            comparison: Optional[Any]) -> ComplianceReport:
    """Map findings to PISF controls, judge them, and persist the report."""
    mapper = ComplianceMapper()  # CompliancePolicyError if policy is bad
    engine = ComplianceEngine(mapper.controls)
    mapping = mapper.map_findings(findings)
    results = engine.evaluate(mapping, engine_scanner_statuses(statuses))
    metadata = dict(mapper.metadata)
    metadata["scanner_statuses"] = [s.model_dump(mode="json") for s in statuses]
    report = ReportGenerator(
        run_id=run_id, target_project=project_name
    ).assemble_report(
        results,
        mapping,
        metadata=metadata,
        excluded_controls=mapper.excluded_controls,
        previous_summary=previous_summary,
        finding_comparison=comparison,
    )
    save_report_artifacts(report, get_settings().runs_dir)
    return report


def _scan_and_assess(store: RunStore, record: RunRecord,
                     target_dir: Path) -> RunRecord:
    """Scan target_dir, assess compliance, persist everything on the run.

    Failures mark the run failed and become safe HTTP errors.
    """
    settings = get_settings()
    try:
        scan, statuses = _scan(target_dir, settings.scanner_timeout_seconds)
        first_scan = record.baseline_findings is None
        comparison = (None if first_scan
                      else compare_findings(record.baseline_findings,
                                            scan.findings))
        previous = None if first_scan else record.baseline_compliance_summary
        report = _assess(record.run_id, record.project_name, scan.findings,
                         statuses, previous, comparison)
        if first_scan:
            store.save_artifact(record.run_id, "baseline_report.json",
                                ReportGenerator.to_json(report))
        saved = store.apply_scan(
            record.run_id, scan.findings, scan.errors,
            scanner_statuses=statuses,
            compliance_summary=report.summary,
        )
        audit("scan_completed" if first_scan else "rescan_completed",
              run_id=record.run_id, findings=len(scan.findings),
              failed_scanners=[s.scanner_id for s in statuses
                               if s.status != ScannerExecutionStatus.COMPLETED],
              compliance_score=report.summary.compliance_score)
        return saved
    except CompliancePolicyError:
        logger.exception("Compliance policy could not be loaded")
        _mark_failed(store, record.run_id)
        raise HTTPException(HTTP_503, POLICY_UNAVAILABLE) from None
    except (ReportStorageError, RunStorageError):
        logger.exception("Could not persist run %s", record.run_id)
        _mark_failed(store, record.run_id)
        raise HTTPException(HTTP_500, STORAGE_FAILED) from None
    except HTTPException:
        raise
    except Exception:
        _mark_failed(store, record.run_id)
        raise  # generic 500 from main.py's handler, no details leak


def _mark_failed(store: RunStore, run_id: str,
                 event: str = "scan_failed") -> None:
    audit(event, run_id=run_id)
    try:
        store.set_status(run_id, RunStatus.failed)
    except Exception:
        logger.exception("Could not mark run %s as failed", run_id)


# ──────────────────────────────────────────────────────────────────────
# Response builders
# ──────────────────────────────────────────────────────────────────────

def _masked_finding(finding: Finding) -> Finding:
    """Output-side masking (defense in depth, also covers run files written
    before _sanitized_finding existed)."""
    return _sanitized_finding(finding)


def _summary_fields(record: RunRecord) -> Dict[str, Any]:
    return {
        "run_id": record.run_id,
        "project_name": record.project_name,
        "status": record.status,
        "created_at": record.created_at,
        "updated_at": record.updated_at,
        "finding_count": len(record.findings),
        "error_count": len(record.errors),
        "patch_count": len(record.patches),
        "compliance_summary": record.compliance_summary,
    }


def _summary(record: RunRecord) -> RunSummaryResponse:
    return RunSummaryResponse(**_summary_fields(record))


def _stored_report(run_id: str) -> Optional[ComplianceReport]:
    try:
        return load_report(run_id, get_settings().runs_dir)
    except ReportStorageError:
        return None


def _score(summary: Optional[ComplianceSummary]) -> Optional[float]:
    return summary.compliance_score if summary else None


def _detail(record: RunRecord) -> RunDetailResponse:
    return RunDetailResponse(
        **_summary_fields(record),
        findings=[_masked_finding(f) for f in record.findings],
        errors=record.errors,
        scanner_statuses=record.scanner_statuses,
        project_tree=record.project_tree,
        patches=record.patches,
        comparison=record.comparison,
        baseline_compliance_summary=record.baseline_compliance_summary,
        baseline_score=_score(record.baseline_compliance_summary),
        current_score=_score(record.compliance_summary),
        compliance_report=_stored_report(record.run_id),
    )


def _store() -> RunStore:
    return get_run_store()


def _load(store: RunStore, run_id: str) -> RunRecord:
    try:
        return store.load(run_id)
    except RunNotFound:
        raise HTTPException(HTTP_404, RUN_NOT_FOUND) from None
    except RunStorageError:
        raise HTTPException(HTTP_500, STORAGE_FAILED) from None


def _find_patch(record: RunRecord, patch_id: str) -> PatchRecord:
    for patch in record.patches:
        if patch.patch_id == patch_id:
            return patch
    raise HTTPException(HTTP_404, PATCH_NOT_FOUND)


# ──────────────────────────────────────────────────────────────────────
# Stateless endpoints
# ──────────────────────────────────────────────────────────────────────

@router.post("/projects", response_model=UploadResponse, status_code=HTTP_201)
def upload_project(file: UploadFile = File(...)) -> UploadResponse:
    settings = get_settings()
    data = _read_upload(file)

    uploads_dir = settings.runs_dir / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    upload_id = uuid.uuid4().hex
    destination = uploads_dir / f"{upload_id}.zip"
    destination.write_bytes(data)
    return UploadResponse(
        upload_id=upload_id,
        filename=_safe_name(file.filename),
        size_bytes=len(data),
    )


@router.post("/scans", response_model=ScanResult, status_code=HTTP_200)
def scan_project(file: UploadFile = File(...)) -> ScanResult:
    settings = get_settings()
    data = _read_upload(file)

    project_dir: Optional[Path] = None
    with tempfile.TemporaryDirectory(prefix="complai-scan-") as work:
        archive = Path(work) / "upload.zip"
        archive.write_bytes(data)
        try:
            project_dir = _extract_project(archive)
        except ImportError:
            raise HTTPException(HTTP_503, EXTRACTION_UNAVAILABLE) from None
        except HTTPException:
            raise
        except Exception:
            logger.exception("Project extraction failed")
            raise HTTPException(HTTP_422, ARCHIVE_REJECTED) from None
        try:
            result = _run_scanners(project_dir, settings.scanner_timeout_seconds)
            audit("scan_completed", mode="stateless",
                  findings=len(result.findings))
            return ScanResult(
                findings=[_masked_finding(f) for f in result.findings],
                errors=result.errors,
            )
        finally:
            if project_dir and project_dir.exists():
                shutil.rmtree(project_dir, ignore_errors=True)


# ──────────────────────────────────────────────────────────────────────
# Run lifecycle
# ──────────────────────────────────────────────────────────────────────

@router.post("/runs", response_model=RunDetailResponse, status_code=HTTP_201,
             tags=["runs"])
def create_run(file: UploadFile = File(...)) -> RunDetailResponse:
    data = _read_upload(file)
    store = _store()
    try:
        record = store.create(_safe_name(file.filename))
    except RunStorageError:
        raise HTTPException(HTTP_500, STORAGE_FAILED) from None
    audit("run_created", run_id=record.run_id, project=record.project_name)

    with _run_lock(record.run_id):
        with tempfile.TemporaryDirectory(prefix="complai-run-") as work:
            archive = Path(work) / "upload.zip"
            archive.write_bytes(data)
            try:
                sandbox, tree = _ingest_project(archive, record.run_id)
            except ImportError:
                _mark_failed(store, record.run_id, "upload_rejected")
                raise HTTPException(HTTP_503, EXTRACTION_UNAVAILABLE) from None
            except Exception:
                logger.exception("Ingestion failed for run %s", record.run_id)
                _mark_failed(store, record.run_id, "upload_rejected")
                _remove_tree(_sandbox_path(record.run_id), paths.sandbox_root())
                raise HTTPException(HTTP_422, ARCHIVE_REJECTED) from None

        try:
            record = store.set_project_tree(record.run_id, tree)
            store.save_artifact(record.run_id, "tree.json", json.dumps(tree))
        except (RunStorageError, ValidationError):
            logger.exception("Could not store project tree")
            _mark_failed(store, record.run_id)
            raise HTTPException(HTTP_500, STORAGE_FAILED) from None
        record = _scan_and_assess(store, record, sandbox)
    return _detail(record)


@router.get("/runs", response_model=List[RunSummaryResponse], tags=["runs"])
def list_runs(limit: int = Query(100, ge=1, le=MAX_LIST_LIMIT)
              ) -> List[RunSummaryResponse]:
    return [_summary(r) for r in _store().list_runs()[:limit]]


@router.get("/runs/{run_id}", response_model=RunDetailResponse, tags=["runs"])
def get_run(run_id: str) -> RunDetailResponse:
    return _detail(_load(_store(), run_id))


@router.get("/runs/{run_id}/report", tags=["runs"],
            responses={200: {"content": {"application/json": {},
                                         "text/markdown": {}}}})
def get_report(run_id: str,
               report_format: Literal["json", "markdown"] = Query(
                   "json", alias="format")) -> Response:
    record = _load(_store(), run_id)  # validates the id, 404 if unknown
    try:
        report = load_report(record.run_id, get_settings().runs_dir)
    except ReportStorageError:
        raise HTTPException(HTTP_404, REPORT_NOT_FOUND) from None
    if report_format == "markdown":
        return Response(
            content=ReportGenerator.to_markdown(report),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition":
                     f'attachment; filename="complai-report-{record.run_id}.md"'},
        )
    return JSONResponse(content=report.model_dump(mode="json"))


@router.post("/runs/{run_id}/remediate", response_model=RemediationResponse,
             tags=["remediation"])
def remediate_run(run_id: str,
                  request: Optional[RemediateRequest] = None
                  ) -> RemediationResponse:
    scope = request or RemediateRequest()
    limit = scope.max_patches or MAX_PROPOSALS_PER_CALL
    store = _store()
    record = _load(store, run_id)
    with _run_lock(record.run_id):
        record = _load(store, record.run_id)
        if record.baseline_findings is None:
            raise HTTPException(HTTP_409, RUN_NOT_SCANNED)
        try:
            scoped = _scoped_record(record, scope)
        except CompliancePolicyError:
            logger.exception("Compliance policy could not be loaded")
            raise HTTPException(HTTP_503, POLICY_UNAVAILABLE) from None
        workcopy = _ensure_workcopy(record.run_id)
        try:
            options = ({"max_patches": scope.max_patches}
                       if scope.max_patches else {})
            proposals = _agent_propose(scoped, workcopy, **options)
        except (ImportError, NotImplementedError, ConfigError):
            raise HTTPException(HTTP_503, REMEDIATION_UNAVAILABLE) from None
        except LLMRateLimitError:
            raise HTTPException(HTTP_429, RATE_LIMITED) from None
        except HTTPException:
            raise
        except Exception:
            logger.exception("Agent failed to propose patches")
            raise HTTPException(HTTP_500, REMEDIATION_FAILED) from None

        views: List[PatchProposalView] = []
        known_ids = {p.patch_id for p in record.patches}
        for raw in list(proposals or [])[:limit]:
            proposal = _validated_proposal(raw, workcopy, known_ids)
            if proposal is None:
                continue
            known_ids.add(proposal.patch_id)
            patch = PatchRecord(
                patch_id=proposal.patch_id,
                file_path=proposal.file_path,
                rule_ids=[r[:128] for r in proposal.rule_ids],
                summary=mask_sensitive_content(proposal.summary)[:200],
                status=PatchStatus.proposed,
                created_at=datetime.now(timezone.utc),
            )
            try:
                store.add_patch(record.run_id, patch)
            except RunStorageError:
                raise HTTPException(HTTP_500, STORAGE_FAILED) from None
            audit("patch_proposed", run_id=record.run_id,
                  patch_id=patch.patch_id, file=patch.file_path,
                  rules=patch.rule_ids)
            views.append(PatchProposalView(
                patch_id=patch.patch_id,
                file_path=patch.file_path,
                rule_ids=patch.rule_ids,
                summary=patch.summary,
                status=patch.status,
                diff_preview=mask_sensitive_content(
                    proposal.diff_preview)[:MAX_PREVIEW_CHARS],
            ))
    return RemediationResponse(run_id=record.run_id, proposals=views)


def _scoped_record(record: RunRecord, scope: RemediateRequest) -> RunRecord:
    """Copy of the record holding only the findings the caller asked about."""
    if not (scope.finding_ids or scope.control_ids):
        return record
    wanted = set(scope.finding_ids)
    if scope.control_ids:
        mapping = ComplianceMapper().map_findings(record.findings)
        for control_id in scope.control_ids:
            wanted.update(f.id for f in
                          mapping.control_findings.get(control_id, []))
    return record.model_copy(update={
        "findings": [f for f in record.findings if f.id in wanted]})


def _validated_proposal(raw: Any, workcopy: Path,
                        known_ids: set) -> Optional[PatchProposal]:
    """Re-validate agent output: model contract, unique id, and a file path
    that stays inside the working copy. Invalid proposals are dropped."""
    try:
        proposal = (raw if isinstance(raw, PatchProposal)
                    else PatchProposal.model_validate(raw))
        # re-run validation even for instances built with model_construct
        proposal = PatchProposal.model_validate(proposal.model_dump())
    except ValidationError:
        logger.warning("Dropping malformed patch proposal")
        return None
    if proposal.patch_id in known_ids:
        logger.warning("Dropping duplicate patch id")
        return None
    rel = proposal.file_path.replace("\\", "/")
    if rel.startswith("/") or ":" in rel or ".." in rel.split("/"):
        logger.warning("Dropping patch proposal with unsafe path")
        return None
    try:
        paths.resolve_within_sandbox(rel, workcopy)
    except ArchiveValidationError:
        logger.warning("Dropping patch proposal outside the working copy")
        return None
    return proposal.model_copy(update={"file_path": rel})


@router.get("/runs/{run_id}/patches", response_model=RemediationResponse,
            tags=["remediation"])
def list_patches(run_id: str) -> RemediationResponse:
    """Patches of a run with their secret-masked diff previews, so the UI can
    show a proposal again after a reload."""
    from backend.agent.patch import PatchApplicationError, load_staged_patches

    record = _load(_store(), run_id)
    try:
        staged = load_staged_patches(record.run_id, get_settings().runs_dir)
    except PatchApplicationError:
        raise HTTPException(HTTP_500, STORAGE_FAILED) from None
    return RemediationResponse(run_id=record.run_id, proposals=[
        PatchProposalView(
            patch_id=p.patch_id, file_path=p.file_path, rule_ids=p.rule_ids,
            summary=p.summary, status=p.status,
            diff_preview=(staged[p.patch_id].diff_preview[:MAX_PREVIEW_CHARS]
                          if p.patch_id in staged else ""),
        )
        for p in record.patches
    ])


@router.post("/runs/{run_id}/patches/{patch_id}/approve",
             response_model=PatchDecisionResponse, tags=["remediation"])
def approve_patch(run_id: str, patch_id: str) -> PatchDecisionResponse:
    """Record approval, then apply the patch to the working copy.

    A failed application is reported as patch status "failed" (HTTP 200);
    an approved patch whose application could not run (agent unavailable)
    stays "approved" and may be approved again to retry.
    """
    store = _store()
    record = _load(store, run_id)
    with _run_lock(record.run_id):
        record = _load(store, record.run_id)
        patch = _find_patch(record, patch_id)
        if patch.status not in (PatchStatus.proposed, PatchStatus.approved):
            raise HTTPException(HTTP_409, PATCH_NOT_PENDING)
        record = _set_patch(store, record.run_id, patch_id, PatchStatus.approved)
        audit("patch_approved", run_id=record.run_id, patch_id=patch_id)
        workcopy = _ensure_workcopy(record.run_id)
        try:
            _agent_apply(record.run_id, patch_id, workcopy)
        except (ImportError, NotImplementedError, ConfigError):
            raise HTTPException(HTTP_503, REMEDIATION_UNAVAILABLE) from None
        except Exception:
            logger.exception("Applying patch failed")
            audit("patch_failed", run_id=record.run_id, patch_id=patch_id)
            record = _set_patch(store, record.run_id, patch_id,
                                PatchStatus.failed)
        else:
            record = _set_patch(store, record.run_id, patch_id,
                                PatchStatus.applied,
                                applied_at=datetime.now(timezone.utc))
            try:
                record = store.set_status(record.run_id, RunStatus.patch_applied)
            except RunStorageError:
                raise HTTPException(HTTP_500, STORAGE_FAILED) from None
            audit("patch_applied", run_id=record.run_id, patch_id=patch_id)
    return PatchDecisionResponse(run_id=record.run_id,
                                 run_status=record.status,
                                 patch=_find_patch(record, patch_id))


@router.post("/runs/{run_id}/patches/{patch_id}/reject",
             response_model=PatchDecisionResponse, tags=["remediation"])
def reject_patch(run_id: str, patch_id: str) -> PatchDecisionResponse:
    store = _store()
    record = _load(store, run_id)
    with _run_lock(record.run_id):
        record = _load(store, record.run_id)
        patch = _find_patch(record, patch_id)
        if patch.status not in (PatchStatus.proposed, PatchStatus.approved):
            raise HTTPException(HTTP_409, PATCH_NOT_PENDING)
        record = _set_patch(store, record.run_id, patch_id, PatchStatus.rejected)
        audit("patch_rejected", run_id=record.run_id, patch_id=patch_id)
    return PatchDecisionResponse(run_id=record.run_id,
                                 run_status=record.status,
                                 patch=_find_patch(record, patch_id))


def _set_patch(store: RunStore, run_id: str, patch_id: str,
               status: PatchStatus,
               applied_at: Optional[datetime] = None) -> RunRecord:
    try:
        return store.set_patch_status(run_id, patch_id, status,
                                      applied_at=applied_at)
    except PatchNotFound:
        raise HTTPException(HTTP_404, PATCH_NOT_FOUND) from None
    except RunStorageError:
        raise HTTPException(HTTP_500, STORAGE_FAILED) from None


@router.post("/runs/{run_id}/rescan", response_model=RescanResponse,
             tags=["remediation"])
def rescan_run(run_id: str) -> RescanResponse:
    """Rescan the working copy (or the original if nothing was patched)."""
    store = _store()
    record = _load(store, run_id)
    with _run_lock(record.run_id):
        record = _load(store, record.run_id)
        if record.baseline_findings is None:
            raise HTTPException(HTTP_409, RUN_NOT_SCANNED)
        workcopy = _workcopy_path(record.run_id)
        target = workcopy if workcopy.is_dir() else _sandbox_path(record.run_id)
        if not target.is_dir():
            raise HTTPException(HTTP_409, RUN_FILES_GONE)
        record = _scan_and_assess(store, record, target)

    baseline = record.baseline_compliance_summary
    current = record.compliance_summary
    delta = None
    if (baseline and current and baseline.compliance_score is not None
            and current.compliance_score is not None):
        delta = round(current.compliance_score - baseline.compliance_score, 1)
    return RescanResponse(
        run_id=record.run_id,
        status=record.status,
        comparison=record.comparison,
        baseline_compliance_summary=baseline,
        compliance_summary=current,
        score_delta=delta,
        scanner_statuses=record.scanner_statuses,
    )


@router.delete("/runs/{run_id}", response_model=DeleteRunResponse,
               tags=["runs"])
def delete_run(run_id: str) -> DeleteRunResponse:
    store = _store()
    record = _load(store, run_id)
    with _run_lock(record.run_id):
        _remove_tree(_sandbox_path(record.run_id), paths.sandbox_root())
        _remove_tree(_workcopy_path(record.run_id), paths.workcopy_root())
        runs_dir = get_settings().runs_dir
        try:
            from backend.agent.patch import delete_staged_patches

            delete_staged_patches(record.run_id, runs_dir)
        except ImportError:
            pass
        for suffix in (".json", ".md"):
            try:
                report_path_for(record.run_id, runs_dir, suffix).unlink(
                    missing_ok=True)
            except OSError:
                logger.exception("Could not delete report for %s", run_id)
                raise HTTPException(HTTP_500, STORAGE_FAILED) from None
        try:
            store.delete_artifacts(record.run_id)
            store.delete(record.run_id)
        except RunNotFound:
            raise HTTPException(HTTP_404, RUN_NOT_FOUND) from None
        except RunStorageError:
            raise HTTPException(HTTP_500, STORAGE_FAILED) from None
    _forget_lock(record.run_id)
    audit("run_deleted", run_id=record.run_id)
    return DeleteRunResponse(run_id=record.run_id, deleted=True)
