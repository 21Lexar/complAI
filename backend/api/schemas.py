"""Pydantic models shared across the backend.

Single source of truth for all data contracts.
Member 3's strict models are authoritative for Finding, ScannerError, ScanResult.
Member 1's compliance models adapted to use Member 3's types.
"""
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


class ControlStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    MANUAL_REVIEW = "manual_review"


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
