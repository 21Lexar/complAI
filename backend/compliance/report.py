"""Compliance Report Generator for Compl-AI.

Implements Privacy by Design / Data Protection (SR-11, SSD Week 14).
Redacts sensitive secrets, passwords, and tokens before assembling reports.
Generates structured ComplianceReport models, exportable Markdown/JSON
summaries, and atomic report artifact storage inside RUNS_DIR
(PRD FR-15, FR-28).
"""

from __future__ import annotations

import datetime
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import ValidationError

from backend.api.schemas import (
    ComplianceReport,
    ComplianceSummary,
    ControlResult,
    ControlStatus,
    ExcludedControl,
    Finding,
    MaskedEvidence,
    ReportComparisonDelta,
)
from backend.compliance.engine import ComplianceEngine
from backend.compliance.mapper import MappingResult
from backend.utils.security import verify_path_within_sandbox


SECRET_PATTERNS = [
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY"
            r"(?: BLOCK)?-----.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?"
            r"PRIVATE KEY(?: BLOCK)?-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY_BLOCK]",
    ),
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY"
            r"(?: BLOCK)?-----"
        ),
        "[REDACTED_PRIVATE_KEY_HEADER]",
    ),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", re.IGNORECASE), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,99}\b"),
        "[REDACTED_STRIPE_KEY]",
    ),
    (
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,100}"),
        "[REDACTED_SLACK_TOKEN]",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
        "[REDACTED_GOOGLE_API_KEY]",
    ),
    (
        re.compile(r"(Bearer\s+)[a-zA-Z0-9_\-\.]{12,}", re.IGNORECASE),
        r"\1[REDACTED_BEARER_TOKEN]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,500}\.eyJ[A-Za-z0-9_-]{10,500}\.[A-Za-z0-9_-]{10,500}"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(
            r"""((?:password|passwd|pwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|access[_-]?key|private[_-]?key|client[_-]?secret|token)\s*[:=]\s*['"])(?!\[REDACTED_)([^'"]+)(['"])""",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_VALUE]\3",
    ),
    (
        re.compile(r"\b[a-fA-F0-9]{32,64}\b"),
        "[REDACTED_HASH_SECRET]",
    ),
]

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_REPORT_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class ReportStorageError(Exception):
    """Raised when a compliance report cannot be safely saved or loaded."""


def mask_sensitive_content(text: str) -> str:
    """Masks secret keys, tokens, and credentials in evidence strings (SR-11)."""
    if not text:
        return ""
    sanitized = text
    for pattern, replacement in SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def _sanitize_markdown_text(text: str) -> str:
    """Redact secrets and strip control/newline characters for safe Markdown rendering."""
    if not text:
        return ""
    masked = mask_sensitive_content(text)
    cleaned = _CONTROL_CHARS_RE.sub(" ", masked)
    return " ".join(cleaned.split()).replace("`", "'")


def sanitize_path(file_path: str, base_dir: Optional[str] = None) -> str:
    if not file_path:
        return ""
    p = Path(file_path)
    if base_dir and p.is_absolute():
        try:
            return p.relative_to(base_dir).as_posix()
        except ValueError:
            pass
    return p.name if p.is_absolute() else file_path


def _validate_report_run_id(run_id: str) -> str:
    if not _REPORT_RUN_ID_RE.fullmatch(run_id or ""):
        raise ReportStorageError("Invalid run_id for report storage")
    return run_id


def report_path_for(run_id: str, runs_dir: Path, suffix: str = ".json") -> Path:
    """Resolve a report artifact path inside runs_dir/reports with containment check."""
    safe_id = _validate_report_run_id(run_id)
    reports_dir = (Path(runs_dir) / "reports").resolve()
    candidate = (reports_dir / f"{safe_id}{suffix}").resolve()
    verify_path_within_sandbox(candidate, reports_dir)
    return candidate


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, target)


def save_report_artifacts(
    report: ComplianceReport,
    runs_dir: Path,
    *,
    write_markdown: bool = True,
) -> Dict[str, Path]:
    """Persist ComplianceReport JSON (and optional Markdown) atomically inside runs_dir."""
    json_path = report_path_for(report.run_id, runs_dir, ".json")
    artifacts: Dict[str, Path] = {"json": json_path}
    try:
        _atomic_write_text(json_path, ReportGenerator.to_json(report))
        if write_markdown:
            md_path = report_path_for(report.run_id, runs_dir, ".md")
            _atomic_write_text(md_path, ReportGenerator.to_markdown(report))
            artifacts["markdown"] = md_path
    except OSError as exc:
        raise ReportStorageError("Compliance report could not be saved") from exc
    return artifacts


def load_report(run_id: str, runs_dir: Path) -> ComplianceReport:
    """Load and validate a stored ComplianceReport JSON artifact from runs_dir."""
    json_path = report_path_for(run_id, runs_dir, ".json")
    try:
        raw = json_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ReportStorageError("Compliance report not found") from None
    except OSError as exc:
        raise ReportStorageError("Compliance report could not be read") from exc
    try:
        return ComplianceReport.model_validate_json(raw)
    except ValidationError as exc:
        raise ReportStorageError("Stored compliance report is invalid") from exc


class ReportGenerator:
    """Builds, formats, and exports privacy-compliant assessment reports."""

    def __init__(self, run_id: Optional[str] = None, target_project: str = "Target Project") -> None:
        self.run_id = run_id or f"run-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        self.target_project = target_project

    def create_masked_evidence(self, finding: Finding, base_dir: Optional[str] = None) -> MaskedEvidence:
        redacted = mask_sensitive_content(finding.evidence)
        clean_path = sanitize_path(finding.file_path, base_dir)
        return MaskedEvidence(
            finding_id=finding.id,
            scanner=finding.scanner,
            rule_id=finding.rule_id,
            file_path=clean_path,
            line_number=finding.line_number,
            redacted_snippet=redacted,
            severity=finding.severity,
        )

    @staticmethod
    def _build_comparison_delta(
        current_summary: ComplianceSummary,
        previous_summary: Optional[ComplianceSummary],
        finding_comparison: Optional[Any],
    ) -> Optional[ReportComparisonDelta]:
        if previous_summary is None and finding_comparison is None:
            return None

        prev_score = previous_summary.compliance_score if previous_summary else None
        curr_score = current_summary.compliance_score
        score_delta: Optional[float] = None
        if prev_score is not None and curr_score is not None:
            score_delta = round(curr_score - prev_score, 1)

        resolved = list(getattr(finding_comparison, "resolved", []) or [])
        introduced = list(getattr(finding_comparison, "introduced", []) or [])
        unchanged = list(getattr(finding_comparison, "unchanged", []) or [])

        return ReportComparisonDelta(
            previous_score=prev_score,
            current_score=curr_score,
            score_delta=score_delta,
            previous_summary=previous_summary,
            resolved_finding_ids=resolved,
            introduced_finding_ids=introduced,
            unchanged_finding_ids=unchanged,
        )

    def assemble_report(
        self,
        results: List[ControlResult],
        mapping_result: MappingResult,
        metadata: Optional[Dict[str, Any]] = None,
        base_dir: Optional[str] = None,
        excluded_controls: Optional[List[ExcludedControl]] = None,
        previous_summary: Optional[ComplianceSummary] = None,
        finding_comparison: Optional[Any] = None,
    ) -> ComplianceReport:
        summary = ComplianceEngine.calculate_summary(results)
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

        enriched_results: List[ControlResult] = []
        for res in results:
            findings = mapping_result.control_findings.get(res.control_id, [])
            masked_items = [self.create_masked_evidence(f, base_dir) for f in findings]
            updated_res = res.model_copy(update={"evidence": masked_items})
            enriched_results.append(updated_res)

        unmapped_evidence = [
            self.create_masked_evidence(f, base_dir)
            for f in mapping_result.unmapped_findings
        ]
        comparison_delta = self._build_comparison_delta(
            current_summary=summary,
            previous_summary=previous_summary,
            finding_comparison=finding_comparison,
        )

        return ComplianceReport(
            run_id=self.run_id,
            timestamp=timestamp,
            target_project=self.target_project,
            summary=summary,
            control_results=enriched_results,
            excluded_controls=list(excluded_controls or []),
            unmapped_findings_count=len(unmapped_evidence),
            unmapped_findings=unmapped_evidence,
            comparison_summary=comparison_delta,
            metadata=metadata or {},
        )

    @staticmethod
    def to_markdown(report: ComplianceReport) -> str:
        score_display = (
            f"**{report.summary.compliance_score:.1f}%**"
            if report.summary.compliance_score is not None
            else "N/A"
        )

        safe_project = _sanitize_markdown_text(report.target_project)
        # Our own 32-hex run ids look like hash secrets to the masker: keep them.
        safe_run_id = (report.run_id if re.fullmatch(r"[0-9a-f]{32}", report.run_id)
                       else _sanitize_markdown_text(report.run_id))
        safe_timestamp = _sanitize_markdown_text(report.timestamp)

        lines = [
            "# Compl-AI Compliance Assessment Report",
            "",
            f"- **Target Project**: `{safe_project}`",
            f"- **Run ID**: `{safe_run_id}`",
            f"- **Timestamp**: `{safe_timestamp}`",
            "- **Compliance Baseline**: Pakistan Information Security Framework (PISF) 2026",
            f"- **Compliance Score**: {score_display}",
            "",
            "## Summary Overview",
            "",
            "| Metric | Count |",
            "|---|---|",
            f"| **Total Controls Assessed** | {report.summary.total_controls} |",
            f"| **Passed (Verified Clean)** | {report.summary.passed} |",
            f"| **Failed (Violations Found)** | {report.summary.failed} |",
            f"| **Manual Review Required** | {report.summary.manual_review} |",
            f"| **Unmapped Scanner Findings** | {report.unmapped_findings_count} |",
            f"| **Excluded Out-of-Scope Controls** | {len(report.excluded_controls)} |",
            "",
        ]

        if report.comparison_summary is not None:
            comp = report.comparison_summary
            prev_disp = f"{comp.previous_score:.1f}%" if comp.previous_score is not None else "N/A"
            curr_disp = f"{comp.current_score:.1f}%" if comp.current_score is not None else "N/A"
            delta_disp = (
                f"{comp.score_delta:+.1f}%"
                if comp.score_delta is not None
                else "N/A"
            )
            lines.extend([
                "## Before vs. After Remediation Comparison",
                "",
                "| Metric | Value |",
                "|---|---|",
                f"| **Baseline Score** | {prev_disp} |",
                f"| **Current Score** | {curr_disp} |",
                f"| **Score Delta** | {delta_disp} |",
                f"| **Findings Resolved** | {len(comp.resolved_finding_ids)} |",
                f"| **Findings Unchanged** | {len(comp.unchanged_finding_ids)} |",
                f"| **Findings Introduced** | {len(comp.introduced_finding_ids)} |",
                "",
            ])

        lines.extend([
            "## Detailed Control Findings",
            "",
        ])

        status_badges = {
            ControlStatus.PASS: "[PASS]",
            ControlStatus.FAIL: "[FAIL]",
            ControlStatus.MANUAL_REVIEW: "[MANUAL REVIEW]",
        }

        for res in report.control_results:
            badge = status_badges.get(res.status, f"[{res.status.value.upper()}]")
            lines.append(f"### {badge} {_sanitize_markdown_text(res.control_id)}: {_sanitize_markdown_text(res.title)}")
            lines.append(f"- **Clause Reference**: `{_sanitize_markdown_text(res.official_clause_reference)}`")
            lines.append(f"- **Domain**: {_sanitize_markdown_text(res.domain)}")
            lines.append(f"- **Status**: `{res.status.value}`")
            lines.append(f"- **Assessment Rationale**: {_sanitize_markdown_text(res.reason)}")

            if res.evidence:
                lines.append(f"- **Detected Violations ({len(res.evidence)} items)**:")
                for ev in res.evidence:
                    safe_path = _sanitize_markdown_text(ev.file_path)
                    loc = f"`{safe_path}`" + (f":L{ev.line_number}" if ev.line_number else "")
                    lines.append(
                        f"  - **[{ev.severity.value.upper()}]** Rule "
                        f"`{ev.scanner.value}:{_sanitize_markdown_text(ev.rule_id)}` at {loc}"
                    )
                    if ev.redacted_snippet:
                        snippet_clean = _sanitize_markdown_text(ev.redacted_snippet)
                        lines.append(f"    *Evidence*: `{snippet_clean}`")
            lines.append("")

        if report.unmapped_findings:
            lines.extend([
                f"## Unmapped Scanner Findings ({len(report.unmapped_findings)})",
                "",
                "The following scanner detections did not match a specific PISF control rule and are surfaced for transparency:",
                "",
            ])
            for ev in report.unmapped_findings:
                safe_path = _sanitize_markdown_text(ev.file_path)
                loc = f"`{safe_path}`" + (f":L{ev.line_number}" if ev.line_number else "")
                lines.append(
                    f"- **[{ev.severity.value.upper()}]** Rule "
                    f"`{ev.scanner.value}:{_sanitize_markdown_text(ev.rule_id)}` at {loc}"
                )
                if ev.redacted_snippet:
                    lines.append(f"  *Evidence*: `{_sanitize_markdown_text(ev.redacted_snippet)}`")
            lines.append("")

        if report.excluded_controls:
            lines.extend([
                f"## Excluded Out-of-Scope Controls ({len(report.excluded_controls)})",
                "",
            ])
            for ex in report.excluded_controls:
                lines.append(
                    f"- **{_sanitize_markdown_text(ex.id)}** (`{_sanitize_markdown_text(ex.official_clause_reference)}`): "
                    f"{_sanitize_markdown_text(ex.title)} — {_sanitize_markdown_text(ex.reason)}"
                )
            lines.append("")

        lines.append("---")
        lines.append("*Generated securely by Compl-AI Compliance Engine (Fail-safe defaults & Privacy by Design applied).*")

        return "\n".join(lines)

    @staticmethod
    def to_json(report: ComplianceReport, indent: int = 2) -> str:
        return report.model_dump_json(indent=indent)
