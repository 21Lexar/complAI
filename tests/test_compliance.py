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
    ComplianceSummary,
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
    ReportStorageError,
    load_report,
    mask_sensitive_content,
    sanitize_path,
    save_report_artifacts,
)
from backend.scanners.config_checks import ConfigScanner, RULES as CONFIG_RULES
from backend.scanners.sast import BANDIT_RULE_IDS, SEMGREP_RULE_IDS
from backend.scanners.secrets import RULES as SECRET_RULES, SecretsScanner
from backend.storage.runs import FindingComparison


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



def test_all_scanner_rules_map_to_controls():
    """Verify every exported Bandit, Semgrep, Secrets, and Config rule maps to a PISF control.

    Bandit B603 (subprocess_without_shell_equals_true) is intentionally informational/unmapped
    because shell=False is the secure invocation pattern.
    """
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    unmapped = []

    synthetic_findings = []
    for rid in BANDIT_RULE_IDS:
        if rid == "B603":
            continue
        synthetic_findings.append(
            Finding(
                id=f"bandit-{rid}-000001",
                scanner=ScannerName.bandit,
                rule_id=rid,
                title=f"Bandit {rid}",
                severity=Severity.medium,
                file_path="app.py",
                line_number=1,
                evidence="code",
            )
        )

    for idx, rid in enumerate(SEMGREP_RULE_IDS):
        synthetic_findings.append(
            Finding(
                id=f"semgrep-{idx:06d}",
                scanner=ScannerName.semgrep,
                rule_id=rid,
                title=f"Semgrep {rid}",
                severity=Severity.high,
                file_path="app.py",
                line_number=1,
                evidence="code",
            )
        )

    for rule in SECRET_RULES:
        synthetic_findings.append(
            Finding(
                id=f"sec-{rule.rule_id[:12]}",
                scanner=ScannerName.custom,
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                file_path="app.py",
                line_number=1,
                evidence="[REDACTED]",
            )
        )

    for rule in CONFIG_RULES:
        synthetic_findings.append(
            Finding(
                id=f"cfg-{rule.rule_id[:12]}",
                scanner=ScannerName.custom,
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                file_path="settings.py",
                line_number=1,
                evidence="setting = true",
            )
        )

    mapping = mapper.map_findings(synthetic_findings)
    unmapped = [f"{f.scanner.value}:{f.rule_id}" for f in mapping.unmapped_findings]
    assert unmapped == [], f"Unmapped scanner rules found: {unmapped}"


def test_specific_new_control_mappings():
    """Verify deserialization, eval/exec, TLS, 0.0.0.0 bind, file hardening, and error-handling mappings."""
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    samples = [
        ("exec1", ScannerName.semgrep, "python.lang.security.audit.exec-use", "PISF-IV-03"),
        ("eval1", ScannerName.semgrep, "python.lang.security.audit.eval-use", "PISF-IV-03"),
        ("pick1", ScannerName.semgrep, "python.lang.security.deserialization.avoid-pickle", "PISF-IV-03"),
        ("yaml1", ScannerName.semgrep, "python.lang.security.audit.insecure-yaml-load", "PISF-IV-03"),
        ("b102", ScannerName.bandit, "B102", "PISF-IV-03"),
        ("b301", ScannerName.bandit, "B301", "PISF-IV-03"),
        ("b302", ScannerName.bandit, "B302", "PISF-IV-03"),
        ("b506", ScannerName.bandit, "B506", "PISF-IV-03"),
        ("tls1", ScannerName.custom, "CONFIG-INSECURE-TLS-SETTING", "PISF-SC-01"),
        ("http1", ScannerName.custom, "CONFIG-PLAIN-ENDPOINT", "PISF-SC-01"),
        ("b501", ScannerName.bandit, "B501", "PISF-SC-01"),
        ("b104", ScannerName.bandit, "B104", "PISF-SC-02"),
        ("b103", ScannerName.bandit, "B103", "PISF-CM-03"),
        ("b108", ScannerName.bandit, "B108", "PISF-CM-03"),
        ("b110", ScannerName.bandit, "B110", "PISF-IV-04"),
        ("b604", ScannerName.bandit, "B604", "PISF-IV-02"),
    ]
    findings = [
        Finding(
            id=f"id-{fid}-000001",
            scanner=scanner,
            rule_id=rule_id,
            title=rule_id,
            severity=Severity.high,
            file_path="app.py",
            line_number=10,
            evidence="example",
        )
        for fid, scanner, rule_id, _ in samples
    ]
    mapping = mapper.map_findings(findings)
    for fid, _, _, expected_ctrl in samples:
        ctrl_ids = {f.id for f in mapping.control_findings[expected_ctrl]}
        assert f"id-{fid}-000001" in ctrl_ids
    assert all(f.id != "id-b104-000001" for f in mapping.control_findings["PISF-AC-02"])


def test_expanded_secret_masking_patterns():
    """Verify ReportGenerator redacts GitHub, Stripe, Slack, Google, JWT, and private key tokens."""
    gh = "ghp_" + "a1B2c3D4e5F6g7H8i9" + "J0k1L2m3N4o5P6q7R8"
    stripe = "sk_live_" + "51H8xYz9AbCdEfGhIjKlMnOpQr"
    slack = "xoxb-" + "1234567890-1234567890123-" + "AbCdEfGhIjKl"
    google = "AIza" + "SyDaB1234567890" + "abcdefghijKLMNOPQRST"
    jwt = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    pk_header = "-----BEGIN RSA " + "PRIVATE KEY-----"

    for token, marker in [
        (gh, "[REDACTED_GITHUB_TOKEN]"),
        (stripe, "[REDACTED_STRIPE_KEY]"),
        (slack, "[REDACTED_SLACK_TOKEN]"),
        (google, "[REDACTED_GOOGLE_API_KEY]"),
        (jwt, "[REDACTED_JWT]"),
        (pk_header, "[REDACTED_PRIVATE_KEY_HEADER]"),
    ]:
        masked = mask_sensitive_content(f"val = '{token}'")
        assert token not in masked
        assert marker in masked


def test_report_includes_unmapped_excluded_and_comparison_delta():
    """Verify ComplianceReport includes unmapped findings (masked), excluded controls, and delta."""
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    engine = ComplianceEngine(mapper.controls)
    generator = ReportGenerator(run_id="run-delta-001", target_project="Demo\n`App`")

    secret_pw = "MySuper" + "Secret123!"
    findings = [
        Finding(
            id="f00000000000unm1",
            scanner=ScannerName.custom,
            rule_id="UNMAPPED-RULE-1",
            title="Unmapped item",
            severity=Severity.low,
            file_path="misc.py",
            line_number=3,
            evidence=f"password = '{secret_pw}'",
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
    prev_summary = ComplianceSummary(
        total_controls=len(mapper.controls),
        passed=10,
        failed=3,
        manual_review=len(mapper.controls) - 13,
        compliance_score=76.9,
    )
    comparison = FindingComparison(
        resolved=["f-old-1", "f-old-2"],
        introduced=[],
        unchanged=["f00000000000unm1"],
    )
    report = generator.assemble_report(
        results=results,
        mapping_result=mapping_res,
        excluded_controls=mapper.excluded_controls,
        previous_summary=prev_summary,
        finding_comparison=comparison,
    )

    assert report.unmapped_findings_count == 1
    assert secret_pw not in report.unmapped_findings[0].redacted_snippet
    assert "[REDACTED_VALUE]" in report.unmapped_findings[0].redacted_snippet
    assert len(report.excluded_controls) == len(mapper.excluded_controls)
    assert report.comparison_summary is not None
    assert report.comparison_summary.score_delta == round(report.summary.compliance_score - 76.9, 1)

    md = generator.to_markdown(report)
    assert "## Before vs. After Remediation Comparison" in md
    assert "## Unmapped Scanner Findings (1)" in md
    assert "## Excluded Out-of-Scope Controls" in md
    assert "Demo\n`App`" not in md
    assert secret_pw not in md


def test_report_artifact_persistence_and_path_traversal(tmp_path: Path):
    """Verify save_report_artifacts/load_report atomic persistence and containment checks."""
    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    engine = ComplianceEngine(mapper.controls)
    generator = ReportGenerator(run_id="0123456789abcdef0123456789abcdef", target_project="Demo")
    mapping_res = mapper.map_findings([])
    results = engine.evaluate(mapping_res)
    report = generator.assemble_report(
        results=results,
        mapping_result=mapping_res,
        excluded_controls=mapper.excluded_controls,
    )

    artifacts = save_report_artifacts(report, tmp_path)
    assert artifacts["json"].exists()
    assert artifacts["markdown"].exists()

    loaded = load_report(report.run_id, tmp_path)
    assert loaded.run_id == report.run_id
    assert len(loaded.excluded_controls) == len(mapper.excluded_controls)

    for bad_id in ("../escape", "..\\escape", "/etc/passwd", "", "-bad"):
        with pytest.raises(ReportStorageError):
            load_report(bad_id, tmp_path)


def test_complai_self_compliance():
    """Compl-AI's own backend source must produce zero FAIL controls on custom scanners."""
    repo_root = Path(__file__).resolve().parent.parent
    backend_dir = repo_root / "backend"

    findings = []
    findings.extend(SecretsScanner(timeout_seconds=30).scan(backend_dir))
    findings.extend(ConfigScanner(timeout_seconds=30).scan(backend_dir))

    mapper = ComplianceMapper(DEFAULT_CONTROLS_PATH)
    engine = ComplianceEngine(mapper.controls)
    mapping_res = mapper.map_findings(findings)

    scanner_statuses = {
        "bandit": ScannerExecutionStatus.COMPLETED,
        "semgrep": ScannerExecutionStatus.COMPLETED,
        "pip-audit": ScannerExecutionStatus.COMPLETED,
        "custom": ScannerExecutionStatus.COMPLETED,
    }
    results = engine.evaluate(mapping_res, scanner_statuses=scanner_statuses)
    failed = [r for r in results if r.status == ControlStatus.FAIL]
    assert failed == [], f"Compl-AI self-compliance failed on controls: {[r.control_id for r in failed]}"

    report = ReportGenerator(run_id="self-audit-001", target_project="complAI").assemble_report(
        results=results,
        mapping_result=mapping_res,
        excluded_controls=mapper.excluded_controls,
    )
    assert report.summary.failed == 0
    assert report.summary.compliance_score == 100.0


def test_markdown_report_keeps_its_own_run_id():
    run_id = "0123456789abcdef0123456789abcdef"
    report = ReportGenerator(run_id=run_id, target_project="Demo").assemble_report(
        [], ComplianceMapper().map_findings([]))
    assert f"**Run ID**: `{run_id}`" in ReportGenerator.to_markdown(report)
