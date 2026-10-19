"""Compliance Assessment Engine for Compl-AI.

Implements status judgment: PASS, FAIL, MANUAL_REVIEW (PRD FR-13).
Adheres strictly to Fail-Safe Defaults (SSD Week 3) and K.I.S.S. (SSD Week 4).
Records explicit reasons for every outcome (PRD FR-14).
Computes documented compliance summary and score (PRD FR-15, FR-16).
"""

from __future__ import annotations

from typing import Dict, List, Optional, Set, Union
from backend.api.schemas import (
    ComplianceSummary,
    Control,
    ControlResult,
    ControlStatus,
    Finding,
    ScannerExecutionStatus,
    Severity,
)
from backend.compliance.mapper import MappingResult


class ComplianceEngine:
    """Evaluates mapped findings against controls and determines compliance status."""

    def __init__(self, controls: List[Control]) -> None:
        self.controls = controls
        self._controls_by_id = {c.id: c for c in controls}

    def _extract_scanners_for_control(self, control: Control) -> Set[str]:
        required: set = set()
        for rule in control.related_scanner_rules:
            if ":" in rule:
                prefix = rule.split(":", 1)[0].lower()
                required.add(prefix)
        return required

    def assess_control(
        self,
        control: Control,
        findings: List[Finding],
        scanner_statuses: Optional[Dict[str, Union[ScannerExecutionStatus, str]]] = None,
    ) -> ControlResult:
        """Evaluates a single control.

        Fail-Safe Defaults (SSD Week 3):
        1. Findings detected -> FAIL.
        2. assessment_method != 'automated' -> MANUAL_REVIEW.
        3. Any required scanner failed, skipped, or status unknown -> MANUAL_REVIEW.
        4. Automated checks ran clean -> PASS.
        """
        scanner_statuses_norm: Dict[str, str] = {}
        if scanner_statuses:
            for k, v in scanner_statuses.items():
                val = v.value if isinstance(v, ScannerExecutionStatus) else str(v)
                scanner_statuses_norm[k.lower()] = val.lower()

        if len(findings) > 0:
            finding_ids = [f.id for f in findings]
            severities = {f.severity.value.upper() for f in findings}
            reason = (
                f"Control failed: {len(findings)} violation(s) detected "
                f"across rules: {', '.join(sorted(set(f.rule_id for f in findings)))} "
                f"(Severities: {', '.join(sorted(severities))})."
            )
            return ControlResult(
                control_id=control.id,
                title=control.title,
                official_clause_reference=control.official_clause_reference,
                domain=control.domain,
                status=ControlStatus.FAIL,
                reason=reason,
                linked_finding_ids=finding_ids,
                evidence=[],
            )

        if control.assessment_method.lower() != "automated":
            reason = (
                f"Manual review required: Control '{control.id}' cannot be proven "
                f"solely by automated static analysis. Requires architectural or procedural review."
            )
            return ControlResult(
                control_id=control.id,
                title=control.title,
                official_clause_reference=control.official_clause_reference,
                domain=control.domain,
                status=ControlStatus.MANUAL_REVIEW,
                reason=reason,
                linked_finding_ids=[],
                evidence=[],
            )

        required_scanners = self._extract_scanners_for_control(control)
        failed_or_missing_scanners: List[str] = []

        if scanner_statuses_norm:
            for sc in required_scanners:
                status = scanner_statuses_norm.get(sc)
                if status is None or status != ScannerExecutionStatus.COMPLETED.value:
                    failed_or_missing_scanners.append(f"{sc} ({status or 'not executed'})")
        elif required_scanners:
            # Fail-safe: no scanner statuses provided but control requires scanners
            for sc in required_scanners:
                failed_or_missing_scanners.append(f"{sc} (status unknown)")

        if failed_or_missing_scanners:
            reason = (
                f"Manual review required: Required automated scanner(s) did not complete successfully: "
                f"{', '.join(failed_or_missing_scanners)}. Inconclusive automated assessment."
            )
            return ControlResult(
                control_id=control.id,
                title=control.title,
                official_clause_reference=control.official_clause_reference,
                domain=control.domain,
                status=ControlStatus.MANUAL_REVIEW,
                reason=reason,
                linked_finding_ids=[],
                evidence=[],
            )

        reason = (
            f"Control passed: All automated scanner checks ({', '.join(sorted(required_scanners)) or 'rules'}) "
            f"executed cleanly with zero detected violations."
        )
        return ControlResult(
            control_id=control.id,
            title=control.title,
            official_clause_reference=control.official_clause_reference,
            domain=control.domain,
            status=ControlStatus.PASS,
            reason=reason,
            linked_finding_ids=[],
            evidence=[],
        )

    def evaluate(
        self,
        mapping_result: MappingResult,
        scanner_statuses: Optional[Dict[str, Union[ScannerExecutionStatus, str]]] = None,
    ) -> List[ControlResult]:
        results: List[ControlResult] = []
        for control in self.controls:
            findings = mapping_result.control_findings.get(control.id, [])
            res = self.assess_control(control, findings, scanner_statuses)
            results.append(res)
        return results

    @staticmethod
    def calculate_summary(results: List[ControlResult]) -> ComplianceSummary:
        passed = sum(1 for r in results if r.status == ControlStatus.PASS)
        failed = sum(1 for r in results if r.status == ControlStatus.FAIL)
        manual_review = sum(1 for r in results if r.status == ControlStatus.MANUAL_REVIEW)
        total = len(results)

        score: Optional[float] = None
        decisive_controls = passed + failed
        if decisive_controls > 0:
            score = round((passed / decisive_controls) * 100.0, 1)

        return ComplianceSummary(
            total_controls=total,
            passed=passed,
            failed=failed,
            manual_review=manual_review,
            compliance_score=score,
        )
