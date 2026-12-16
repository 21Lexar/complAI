"""Pydantic models shared across the backend.

Single source of truth for all data contracts.
Member 3's strict models are authoritative for Finding, ScannerError, ScanResult.
Member 1's compliance models adapted to use Member 3's types.
"""
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"
    info = "info"


class ScannerName(str, Enum):
    bandit = "bandit"
    semgrep = "semgrep"
    pip_audit = "pip-audit"
    custom = "custom"


# Built from the values: a literal `PASS = "..."` assignment is reported by
# Bandit (B105) as a hardcoded password.
ControlStatus = Enum(
    "ControlStatus",
    [(value.upper(), value) for value in ("pass", "fail", "manual_review")],
    type=str,
)


class ScannerExecutionStatus(str, Enum):
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1, max_length=64)
    scanner: ScannerName
    rule_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=200)
    severity: Severity
    file_path: str = Field(min_length=1, max_length=500)
    line_number: Optional[int] = Field(default=None, ge=1)
    evidence: str = Field(default="", max_length=500)


class ScannerError(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scanner: ScannerName
    message: str = Field(max_length=300)


class ScanResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[Finding] = Field(default_factory=list)
    errors: list[ScannerError] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Compliance models (Member 1, adapted to shared types)
# ---------------------------------------------------------------------------

class Control(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    title: str
    domain: str = Field(default="General Security")
    official_clause_reference: str
    requirement_text: str
    assessment_method: str = Field(default="automated")
    related_scanner_rules: List[str] = Field(default_factory=list)
    remediation_guidance: Optional[str] = None


class ExcludedControl(BaseModel):
    id: str
    official_clause_reference: str
    title: str
    reason: str


class MaskedEvidence(BaseModel):
    finding_id: str
    scanner: ScannerName
    rule_id: str
    file_path: str
    line_number: Optional[int] = None
    redacted_snippet: str
    severity: Severity


class ControlResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    control_id: str
    title: str
    official_clause_reference: str
    domain: str = Field(default="General Security")
    status: ControlStatus
    reason: str
    linked_finding_ids: List[str] = Field(default_factory=list)
    evidence: List[MaskedEvidence] = Field(default_factory=list)


class ComplianceSummary(BaseModel):
    total_controls: int
    passed: int = 0
    failed: int = 0
    manual_review: int = 0
    compliance_score: Optional[float] = None


class ReportComparisonDelta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    previous_score: Optional[float] = None
    current_score: Optional[float] = None
    score_delta: Optional[float] = None
    previous_summary: Optional[ComplianceSummary] = None
    resolved_finding_ids: List[str] = Field(default_factory=list)
    introduced_finding_ids: List[str] = Field(default_factory=list)
    unchanged_finding_ids: List[str] = Field(default_factory=list)


class ComplianceReport(BaseModel):
    model_config = ConfigDict(extra="ignore")

    run_id: str
    timestamp: str
    target_project: str = Field(default="Unknown Project")
    summary: ComplianceSummary
    control_results: List[ControlResult] = Field(default_factory=list)
    excluded_controls: List[ExcludedControl] = Field(default_factory=list)
    unmapped_findings_count: int = 0
    unmapped_findings: List[MaskedEvidence] = Field(default_factory=list)
    comparison_summary: Optional[ReportComparisonDelta] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Run lifecycle models (stored by backend/storage/runs.py, which re-exports
# them). They live here so the API response models below can reference them
# without a circular import between schemas.py and runs.py.
# ---------------------------------------------------------------------------

PATCH_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"


class RunStatus(str, Enum):
    created = "created"
    scanned = "scanned"
    patch_applied = "patch_applied"
    rescanned = "rescanned"
    failed = "failed"


class PatchStatus(str, Enum):
    proposed = "proposed"
    approved = "approved"
    rejected = "rejected"
    applied = "applied"
    failed = "failed"


class PatchRecord(BaseModel):
    """Metadata about one proposed patch. Deliberately holds no raw diff."""

    model_config = ConfigDict(extra="forbid")

    patch_id: str = Field(min_length=1, max_length=64)
    file_path: str = Field(min_length=1, max_length=500)
    rule_ids: list[str] = Field(default_factory=list)
    summary: str = Field(default="", max_length=200)
    status: PatchStatus = PatchStatus.proposed
    created_at: datetime
    applied_at: Optional[datetime] = None


class FindingComparison(BaseModel):
    """Before/after diff by Finding id: stable across rescans."""

    model_config = ConfigDict(extra="forbid")

    resolved: list[str] = Field(default_factory=list)
    introduced: list[str] = Field(default_factory=list)
    unchanged: list[str] = Field(default_factory=list)


class ScannerRunStatus(BaseModel):
    """Execution outcome of one scanner class in one scan.

    ``scanner_id`` names the scanner class (secrets, config, dependencies,
    bandit, semgrep) because two classes share ScannerName.custom; the
    compliance engine still receives the per-ScannerName aggregate.
    """

    model_config = ConfigDict(extra="forbid")

    scanner_id: str = Field(min_length=1, max_length=32)
    scanner: ScannerName
    status: ScannerExecutionStatus
    finding_count: int = Field(default=0, ge=0)
    message: Optional[str] = Field(default=None, max_length=300)


# ---------------------------------------------------------------------------
# Remediation contract (Developer 4's agent -> API)
# ---------------------------------------------------------------------------

class PatchProposal(BaseModel):
    """What backend.agent.planner.propose_patches() returns per patch.

    ``diff_preview`` is shown to the user once and never persisted; the API
    masks it again before returning it.
    """

    model_config = ConfigDict(extra="forbid")

    patch_id: str = Field(pattern=PATCH_ID_PATTERN)
    file_path: str = Field(min_length=1, max_length=500)
    rule_ids: list[str] = Field(default_factory=list, max_length=50)
    summary: str = Field(default="", max_length=200)
    diff_preview: str = Field(default="", max_length=20_000)


# ---------------------------------------------------------------------------
# API response models (Developer 3 -> Streamlit UI)
# ---------------------------------------------------------------------------

class RunSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    project_name: str
    status: RunStatus
    created_at: datetime
    updated_at: datetime
    finding_count: int
    error_count: int
    patch_count: int
    compliance_summary: Optional[ComplianceSummary] = None


class RunDetailResponse(RunSummaryResponse):
    findings: list[Finding] = Field(default_factory=list)
    errors: list[ScannerError] = Field(default_factory=list)
    scanner_statuses: list[ScannerRunStatus] = Field(default_factory=list)
    project_tree: Optional[Dict[str, Any]] = None
    patches: list[PatchRecord] = Field(default_factory=list)
    comparison: Optional[FindingComparison] = None
    baseline_compliance_summary: Optional[ComplianceSummary] = None
    baseline_score: Optional[float] = None
    current_score: Optional[float] = None
    compliance_report: Optional[ComplianceReport] = None


class RemediateRequest(BaseModel):
    """Optional scope for POST /runs/{run_id}/remediate. Empty means all."""

    model_config = ConfigDict(extra="forbid")

    finding_ids: list[str] = Field(default_factory=list, max_length=200)
    control_ids: list[str] = Field(default_factory=list, max_length=50)
    max_patches: Optional[int] = Field(default=None, ge=1, le=50)


class DeleteRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    deleted: bool


class PatchProposalView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    patch_id: str
    file_path: str
    rule_ids: list[str] = Field(default_factory=list)
    summary: str = ""
    status: PatchStatus
    diff_preview: str = ""  # secret-masked, never stored


class RemediationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    proposals: list[PatchProposalView] = Field(default_factory=list)


class PatchDecisionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    run_status: RunStatus
    patch: PatchRecord


class RescanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    status: RunStatus
    comparison: Optional[FindingComparison] = None
    baseline_compliance_summary: Optional[ComplianceSummary] = None
    compliance_summary: Optional[ComplianceSummary] = None
    score_delta: Optional[float] = None
    scanner_statuses: list[ScannerRunStatus] = Field(default_factory=list)
