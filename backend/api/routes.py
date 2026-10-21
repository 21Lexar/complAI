"""API routes: project upload and scanning (week 2 scope).

Two endpoints only:
- POST /api/v1/projects  -> store an uploaded ZIP, return an upload id
- POST /api/v1/scans     -> extract (Member 2) then run the scanners

Uploads are untrusted, so the endpoint:
- enforces the upload size limit here, reading the body in chunks and
  aborting as soon as the cap is exceeded (never trusts Content-Length);
- accepts only real ZIP archives (magic bytes, not the declared type);
- never uses the uploaded filename for a path: archives are stored under
  a generated id and the client name is only echoed back, base-name only.

The scan endpoint delegates extraction to Member 2's safe-extraction
function through a single seam (_extract_project). Until that module
lands, calling it fails closed with 503, never a stack trace.
"""
import logging
import shutil
import tempfile
import uuid
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile, status
from pydantic import BaseModel, ConfigDict

from backend.api.schemas import ScanResult
from backend.config import get_settings
from backend.scanners.base import run_scanner
from backend.scanners.config_checks import ConfigScanner
from backend.scanners.dependencies import DependencyScanner
from backend.scanners.sast import BanditScanner, SemgrepScanner
from backend.scanners.secrets import SecretsScanner

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["scan"])

ZIP_MAGIC = b"PK\x03\x04"
UPLOAD_CHUNK = 1024 * 1024
MAX_FILENAME_CHARS = 100
EXTRACTION_UNAVAILABLE = "Project extraction is not available"
ARCHIVE_REJECTED = "The archive could not be processed"
NOT_A_ZIP = "Only ZIP archives are supported"
TOO_LARGE = "Uploaded archive exceeds the size limit"
EMPTY_UPLOAD = "Uploaded archive is empty"
SCANNER_CLASSES = (
    SecretsScanner,
    ConfigScanner,
    DependencyScanner,
    BanditScanner,
    SemgrepScanner,
)


class UploadResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    upload_id: str
    filename: str
    size_bytes: int


def _safe_name(filename: str | None) -> str:
    base = Path(filename or "").name
    cleaned = "".join(ch for ch in base if ch.isprintable()).strip()
    return cleaned[:MAX_FILENAME_CHARS] or "upload.zip"


async def _read_limited(file: UploadFile, limit: int) -> bytes:
    chunks: list = []
    total = 0
    while True:
        chunk = await file.read(UPLOAD_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise HTTPException(
                status.HTTP_413_CONTENT_TOO_LARGE, TOO_LARGE)
        chunks.append(chunk)
    if total == 0:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, EMPTY_UPLOAD)
    return b"".join(chunks)


def _require_zip(file: UploadFile, data: bytes) -> None:
    if not data.startswith(ZIP_MAGIC):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, NOT_A_ZIP)


def _extract_project(archive_path: Path) -> Path:
    """Seam for Member 2's safe-extraction function.

    Kept to a single lazy import so the rest of the app imports and runs
    before the ingestion module exists.
    """
    from backend.ingestion.upload import receive_and_extract

    return receive_and_extract(archive_path)


def _run_scanners(project_dir: Path, timeout_seconds: int) -> ScanResult:
    findings: list = []
    errors: list = []
    for scanner_class in SCANNER_CLASSES:
        result = run_scanner(scanner_class(timeout_seconds=timeout_seconds),
                             project_dir)
        findings.extend(result.findings)
        errors.extend(result.errors)
    return ScanResult(findings=findings, errors=errors)


@router.post("/projects", response_model=UploadResponse,
             status_code=status.HTTP_201_CREATED)
async def upload_project(file: UploadFile = File(...)) -> UploadResponse:
    settings = get_settings()
    data = await _read_limited(file, settings.max_upload_bytes)
    _require_zip(file, data)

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


@router.post("/scans", response_model=ScanResult,
             status_code=status.HTTP_200_OK)
async def scan_project(file: UploadFile = File(...)) -> ScanResult:
    settings = get_settings()
    data = await _read_limited(file, settings.max_upload_bytes)
    _require_zip(file, data)

    project_dir: Path | None = None
    with tempfile.TemporaryDirectory(prefix="complai-scan-") as work:
        workdir = Path(work)
        archive = workdir / "upload.zip"
        archive.write_bytes(data)
        try:
            project_dir = _extract_project(archive)
        except ImportError:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE, EXTRACTION_UNAVAILABLE)
        except HTTPException:
            raise
        except Exception:
            logger.exception("Project extraction failed")
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, ARCHIVE_REJECTED)
        try:
            return _run_scanners(project_dir, settings.scanner_timeout_seconds)
        finally:
            if project_dir and project_dir.exists():
                shutil.rmtree(project_dir, ignore_errors=True)
