"""Tests for Compl-AI Compliance Engine.

Verifies:
- Defensive validation of controls.json (SSD Weeks 5-6)
- Risk management & control metadata integrity (SSD Week 2)
- Fail-safe defaults & status state transitions (SSD Week 3)
- Policy-mechanism separation in mapper (SSD Week 4)
- K.I.S.S. deterministic scoring (SSD Week 4)
- Privacy by design secret masking (SSD Week 14, SR-11)
- Report serialization in JSON and Markdown (PRD FR-15, FR-28)
"""

import json
from pathlib import Path
import pytest

from backend.api.schemas import (
    Control,
    ControlResult,
    ControlStatus,
    Finding,
    ScannerExecutionStatus,
    ScannerName,
    Severity,
)
from backend.compliance.engine import ComplianceEngine
from backend.compliance.mapper import (
    ComplianceMapper,
    CompliancePolicyError,
    DEFAULT_CONTROLS_PATH,
)
from backend.compliance.report import (
    ReportGenerator,
    mask_sensitive_content,
    sanitize_path,
)


def test_default_controls_catalogue_validity():
    """Verify default controls.json loads correctly and adheres to PRD requirements."""
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    assert len(mapper.controls) >= 8, "MVP should support between 8 and 12 controls"
    assert len(mapper.excluded_controls) > 0, "Excluded controls must be documented"

    for ctrl in mapper.controls:
        assert ctrl.id.startswith("PISF-"), f"Invalid ID format: {ctrl.id}"
        assert ctrl.official_clause_reference.startswith("PISF-2026-"), "Clause must reference PISF 2026"
        assert len(ctrl.title) > 0
        assert len(ctrl.requirement_text) > 0


def test_catalogue_schema_validation_fails_closed(tmp_path: Path):
    """Defensive coding: Ensure malformed catalogue fails closed."""
    bad_file = tmp_path / "bad_controls.json"

    bad_file.write_text("", encoding="utf-8")
    with pytest.raises(CompliancePolicyError):
        ComplianceMapper(bad_file)

    bad_data = {
        "controls": [
            {
                "id": "PISF-TEST-01",
                "title": "Incomplete Control",
                "requirement_text": "Some text",
            }
        ]
    }
    bad_file.write_text(json.dumps(bad_data), encoding="utf-8")
    with pytest.raises(CompliancePolicyError):
        ComplianceMapper(bad_file)

    duplicate_data = {
        "controls": [
            {
                "id": "PISF-DUP-01",
                "official_clause_reference": "Clause 1",
                "title": "Dup 1",
                "requirement_text": "Text",
            },
            {
                "id": "PISF-DUP-01",
                "official_clause_reference": "Clause 2",
                "title": "Dup 2",
                "requirement_text": "Text",
            },
        ]
    }
    bad_file.write_text(json.dumps(duplicate_data), encoding="utf-8")
    with pytest.raises(CompliancePolicyError, match="Duplicate control ID"):
        ComplianceMapper(bad_file)


def test_mapper_finding_association():
    """Test mapping findings to controls with exact, wildcard, and bare rule matching."""
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)

    findings = [
        Finding(
            id="f000000000000001",
            scanner=ScannerName.bandit,
            rule_id="B608",
            title="SQL Injection found",
            severity=Severity.high,
            file_path="app/db.py",
            line_number=25,
            evidence="cursor.execute('SELECT * FROM users WHERE id = ' + user_id)",
        ),
        Finding(
            id="f000000000000002",
            scanner=ScannerName.pip_audit,
            rule_id="CVE-2023-12345",
            title="Vulnerable dependency",
            severity=Severity.critical,
            file_path="requirements.txt",
            line_number=3,
            evidence="requests==2.19.0 vulnerable to CVE-2023-12345",
        ),
        Finding(
            id="f000000000000003",
            scanner=ScannerName.custom,
            rule_id="UNKNOWN-999",
            title="Random warning",
            severity=Severity.low,
            file_path="app/misc.py",
            line_number=1,
            evidence="misc code",
        ),
    ]

    result = mapper.map_findings(findings)

    assert "PISF-IV-01" in result.control_findings
    sql_findings = result.control_findings["PISF-IV-01"]
    assert len(sql_findings) == 1
    assert sql_findings[0].id == "f000000000000001"

    assert "PISF-SM-01" in result.control_findings
    dep_findings = result.control_findings["PISF-SM-01"]
    assert len(dep_findings) == 1
    assert dep_findings[0].id == "f000000000000002"

    assert len(result.unmapped_findings) == 1
    assert result.unmapped_findings[0].id == "f000000000000003"


def test_engine_pass_and_fail_evaluations():
    """Test engine correctly marks controls as PASS or FAIL based on findings."""
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    engine = ComplianceEngine(mapper.controls)

    findings = [
        Finding(
            id="f000000000000001",
            scanner=ScannerName.bandit,
            rule_id="B608",
            title="SQL injection",
            severity=Severity.high,
            file_path="app/db.py",
            line_number=12,
            evidence="query = 'SELECT * FROM users WHERE id=' + uid",
        )
    ]
    mapping_res = mapper.map_findings(findings)
    scanner_statuses = {
        "bandit": ScannerExecutionStatus.COMPLETED,
        "semgrep": ScannerExecutionStatus.COMPLETED,
        "pip-audit": ScannerExecutionStatus.COMPLETED,
        "custom": ScannerExecutionStatus.COMPLETED,
    }
    results = engine.evaluate(mapping_res, scanner_statuses=scanner_statuses)

    results_by_id = {r.control_id: r for r in results}

    assert results_by_id["PISF-IV-01"].status == ControlStatus.FAIL
    assert "f000000000000001" in results_by_id["PISF-IV-01"].linked_finding_ids
    assert "violation(s) detected" in results_by_id["PISF-IV-01"].reason

    assert results_by_id["PISF-AC-01"].status == ControlStatus.PASS
    assert "executed cleanly" in results_by_id["PISF-AC-01"].reason


def test_engine_fail_safe_defaults_for_manual_and_scanner_failure():
    """SSD Week 3: Absence of evidence is not evidence of absence."""
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    engine = ComplianceEngine(mapper.controls)

    mapping_res = mapper.map_findings([])
    results = engine.evaluate(mapping_res)
    results_by_id = {r.control_id: r for r in results}

    assert results_by_id["PISF-LG-01"].status == ControlStatus.MANUAL_REVIEW
    assert "Manual review required" in results_by_id["PISF-LG-01"].reason

    scanner_statuses = {
        "bandit": ScannerExecutionStatus.FAILED,
        "semgrep": ScannerExecutionStatus.COMPLETED,
        "pip-audit": ScannerExecutionStatus.COMPLETED,
        "custom": ScannerExecutionStatus.COMPLETED,
    }
    results_with_failure = engine.evaluate(mapping_res, scanner_statuses=scanner_statuses)
    results_with_failure_by_id = {r.control_id: r for r in results_with_failure}

    assert results_with_failure_by_id["PISF-CR-01"].status == ControlStatus.MANUAL_REVIEW
    assert "scanner(s) did not complete successfully" in results_with_failure_by_id["PISF-CR-01"].reason


def test_engine_fail_safe_when_no_scanner_statuses():
    """SSD Week 3: When no scanner statuses are provided, controls with
    required scanners must NOT silently pass."""
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    engine = ComplianceEngine(mapper.controls)

    mapping_res = mapper.map_findings([])
    results = engine.evaluate(mapping_res, scanner_statuses=None)
    results_by_id = {r.control_id: r for r in results}

    assert results_by_id["PISF-AC-01"].status == ControlStatus.MANUAL_REVIEW
    assert "status unknown" in results_by_id["PISF-AC-01"].reason


def test_scoring_calculation():
    """Verify compliance score formula is transparent and documented (FR-16)."""
    mock_results = [
        ControlResult(
            control_id="C1",
            title="T1",
            official_clause_reference="R1",
            status=ControlStatus.PASS,
            reason="Pass",
        ),
        ControlResult(
            control_id="C2",
            title="T2",
            official_clause_reference="R2",
            status=ControlStatus.PASS,
            reason="Pass",
        ),
        ControlResult(
            control_id="C3",
            title="T3",
            official_clause_reference="R3",
            status=ControlStatus.FAIL,
            reason="Fail",
        ),
        ControlResult(
            control_id="C4",
            title="T4",
            official_clause_reference="R4",
            status=ControlStatus.FAIL,
            reason="Fail",
        ),
        ControlResult(
            control_id="C5",
            title="T5",
            official_clause_reference="R5",
            status=ControlStatus.MANUAL_REVIEW,
            reason="Review",
        ),
    ]

    summary = ComplianceEngine.calculate_summary(mock_results)
    assert summary.total_controls == 5
    assert summary.passed == 2
    assert summary.failed == 2
    assert summary.manual_review == 1
    assert summary.compliance_score == 50.0


def test_privacy_by_design_secret_masking():
    """SSD Week 14, SR-11: Secret values must never appear unmasked in reports."""
    raw_evidence_aws = "aws_key = 'AKIAIOSFODNN7EXAMPLE'"
    masked_aws = mask_sensitive_content(raw_evidence_aws)
    assert "AKIAIOSFODNN7EXAMPLE" not in masked_aws
    assert "[REDACTED_AWS_KEY]" in masked_aws

    raw_evidence_pwd = "password = 'SuperSecretP@ssw0rd!'"
    masked_pwd = mask_sensitive_content(raw_evidence_pwd)
    assert "SuperSecretP@ssw0rd!" not in masked_pwd
    assert "[REDACTED_VALUE]" in masked_pwd

    raw_evidence_bearer = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    masked_bearer = mask_sensitive_content(raw_evidence_bearer)
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in masked_bearer
    assert "[REDACTED_BEARER_TOKEN]" in masked_bearer


def test_full_report_generation_and_markdown_export():
    """Verify complete report generation, serialization, and Markdown formatting."""
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    engine = ComplianceEngine(mapper.controls)
    generator = ReportGenerator(run_id="run-test-001", target_project="DemoApp")

    findings = [
        Finding(
            id="f00000000000sec1",
            scanner=ScannerName.custom,
            rule_id="SECRET-HARDCODED-CREDENTIAL",
            title="Hardcoded API key detected",
            severity=Severity.critical,
            file_path="config/settings.py",
            line_number=45,
            evidence="api_key = 'AKIA1234567890ABCDEF'",
        )
    ]

    scanner_statuses = {
        "bandit": ScannerExecutionStatus.COMPLETED,
        "semgrep": ScannerExecutionStatus.COMPLETED,
        "pip-audit": ScannerExecutionStatus.COMPLETED,
        "custom": ScannerExecutionStatus.COMPLETED,
    }
    mapping_res = mapper.map_findings(findings)
    results = engine.evaluate(mapping_res, scanner_statuses=scanner_statuses)
    report = generator.assemble_report(
        results=results,
        mapping_result=mapping_res,
    )

    assert report.run_id == "run-test-001"
    assert report.summary.total_controls == len(mapper.controls)
    assert report.summary.failed >= 1

    secret_ctrl_res = next(r for r in report.control_results if r.control_id == "PISF-AC-01")
    assert len(secret_ctrl_res.evidence) == 1
    assert "AKIA1234567890ABCDEF" not in secret_ctrl_res.evidence[0].redacted_snippet
    assert "[REDACTED_AWS_KEY]" in secret_ctrl_res.evidence[0].redacted_snippet

    json_output = generator.to_json(report)
    assert "run-test-001" in json_output
    assert "AKIA1234567890ABCDEF" not in json_output

    markdown_output = generator.to_markdown(report)
    assert "# Compl-AI Compliance Assessment Report" in markdown_output
    assert "PISF-AC-01" in markdown_output
    assert "[FAIL]" in markdown_output
