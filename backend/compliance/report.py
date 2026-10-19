"""Compliance Report Generator for Compl-AI.

Implements Privacy by Design / Data Protection (SR-11, SSD Week 14).
Redacts sensitive secrets, passwords, and tokens before assembling reports.
Generates structured ComplianceReport models and exportable Markdown summaries (PRD FR-15, FR-28).
"""

from __future__ import annotations

import datetime
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.api.schemas import (
    ComplianceReport,
    ComplianceSummary,
    ControlResult,
    ControlStatus,
    Finding,
    MaskedEvidence,
    ScannerName,
    Severity,
)
from backend.compliance.engine import ComplianceEngine
from backend.compliance.mapper import MappingResult


SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}", re.IGNORECASE), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", re.DOTALL),
        "[REDACTED_PRIVATE_KEY_BLOCK]",
    ),
    (
        re.compile(r"""((?:password|passwd|secret|token|api_key|apikey)\s*=\s*['"])(?!\[REDACTED_)([^'"]+)(['"])""", re.IGNORECASE),
        r"\1[REDACTED_VALUE]\3",
    ),
    (
        re.compile(r"(Bearer\s+)[a-zA-Z0-9_\-\.]{12,}", re.IGNORECASE),
        r"\1[REDACTED_BEARER_TOKEN]",
    ),
    (
        re.compile(r"\b[a-fA-F0-9]{32,64}\b"),
        "[REDACTED_HASH_SECRET]",
    ),
]


def mask_sensitive_content(text: str) -> str:
    """Masks secret keys, tokens, and credentials in evidence strings (SR-11)."""
    if not text:
        return ""
    sanitized = text
    for pattern, replacement in SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def sanitize_path(file_path: str, base_dir: Optional[str] = None) -> str:
    if not file_path:
        return ""
    p = Path(file_path)
    if base_dir and p.is_absolute():
        try:
            return str(p.relative_to(base_dir))
        except ValueError:
            pass
    return p.name if p.is_absolute() else file_path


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

    def assemble_report(
        self,
        results: List[ControlResult],
        mapping_result: MappingResult,
        metadata: Optional[Dict[str, Any]] = None,
        base_dir: Optional[str] = None,
    ) -> ComplianceReport:
        summary = ComplianceEngine.calculate_summary(results)
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

        enriched_results: List[ControlResult] = []
        for res in results:
            findings = mapping_result.control_findings.get(res.control_id, [])
            masked_items = [self.create_masked_evidence(f, base_dir) for f in findings]
            updated_res = res.model_copy(update={"evidence": masked_items})
            enriched_results.append(updated_res)

        return ComplianceReport(
            run_id=self.run_id,
            timestamp=timestamp,
            target_project=self.target_project,
            summary=summary,
            control_results=enriched_results,
            metadata=metadata or {},
        )

    @staticmethod
    def to_markdown(report: ComplianceReport) -> str:
        score_display = (
            f"**{report.summary.compliance_score:.1f}%**"
            if report.summary.compliance_score is not None
            else "N/A"
        )

        lines = [
            "# Compl-AI Compliance Assessment Report",
            "",
            f"- **Target Project**: `{report.target_project}`",
            f"- **Run ID**: `{report.run_id}`",
            f"- **Timestamp**: `{report.timestamp}`",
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
            "",
            "## Detailed Control Findings",
            "",
        ]

        status_badges = {
            ControlStatus.PASS: "[PASS]",
            ControlStatus.FAIL: "[FAIL]",
            ControlStatus.MANUAL_REVIEW: "[MANUAL REVIEW]",
        }

        for res in report.control_results:
            badge = status_badges.get(res.status, f"[{res.status.value.upper()}]")
            lines.append(f"### {badge} {res.control_id}: {res.title}")
            lines.append(f"- **Clause Reference**: `{res.official_clause_reference}`")
            lines.append(f"- **Domain**: {res.domain}")
            lines.append(f"- **Status**: `{res.status.value}`")
            lines.append(f"- **Assessment Rationale**: {res.reason}")

            if res.evidence:
                lines.append(f"- **Detected Violations ({len(res.evidence)} items)**:")
                for ev in res.evidence:
                    loc = f"`{ev.file_path}`" + (f":L{ev.line_number}" if ev.line_number else "")
                    lines.append(f"  - **[{ev.severity.value.upper()}]** Rule `{ev.scanner.value}:{ev.rule_id}` at {loc}")
                    if ev.redacted_snippet:
                        snippet_clean = ev.redacted_snippet.strip().replace("\n", " ")
                        lines.append(f"    *Evidence*: `{snippet_clean}`")
            lines.append("")

        lines.append("---")
        lines.append("*Generated securely by Compl-AI Compliance Engine (Fail-safe defaults & Privacy by Design applied).*")

        return "\n".join(lines)

    @staticmethod
    def to_json(report: ComplianceReport, indent: int = 2) -> str:
        return report.model_dump_json(indent=indent)
