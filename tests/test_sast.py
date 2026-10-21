"""
tests/test_sast.py
==================
SAST scanner integration tests for Compl-AI.

Owner  : Member 2 (Ingestion & SAST)
PRD refs: FR-5, FR-6, FR-10, SR-9, SR-10

Tests cover:
    1. Bandit finds planted vulnerabilities in vulnerable_app
    2. Semgrep finds planted vulnerabilities in vulnerable_app
    3. Secure app produces zero / minimal findings (false-positive check)
    4. Finding normalisation format matches the contract
    5. Scanner errors are captured gracefully (NFR – Reliability)
    6. Deterministic finding IDs
    7. Rule-ID export list is complete

NOTE: Tests 1 and 2 require Bandit and Semgrep to be installed on the
system.  If they are not installed, those tests are skipped with a
clear message.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.api.schemas import Finding, ScannerName, Severity
from backend.scanners.sast import (
    BANDIT_RULE_IDS,
    SEMGREP_RULE_IDS,
    _deterministic_id,
    _normalise_bandit,
    _normalise_semgrep,
    _run_bandit,
    _run_semgrep,
)

# ──────────────────────────────────────────────────────────────────────
# Paths to fixtures
# ──────────────────────────────────────────────────────────────────────

FIXTURES = Path(__file__).resolve().parent / "fixtures"
VULNERABLE_APP = FIXTURES / "vulnerable_app"
SECURE_APP = FIXTURES / "secure_app"
EXPECTED_FINDINGS = VULNERABLE_APP / "expected_findings.json"


def _has_bandit() -> bool:
    import subprocess
    try:
        subprocess.run(
            ["bandit", "--version"],
            capture_output=True, timeout=10,
        )
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def _has_semgrep() -> bool:
    import subprocess
    try:
        subprocess.run(
            ["semgrep", "--version"],
            capture_output=True, timeout=10,
        )
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


# ──────────────────────────────────────────────────────────────────────
# Finding contract validation helpers
# ──────────────────────────────────────────────────────────────────────

def _validate_finding_format(finding: Finding) -> None:
    """Assert that a Finding object matches the contract."""
    assert isinstance(finding, Finding)
    assert finding.severity in Severity
    assert finding.line_number is None or finding.line_number >= 1
    assert isinstance(finding.evidence, str)
    assert len(finding.id) == 16


# ══════════════════════════════════════════════════════════════════════
# 1. BANDIT INTEGRATION  (FR-5)
# ══════════════════════════════════════════════════════════════════════

@pytest.mark.skipif(not _has_bandit(), reason="Bandit not installed")
class TestBanditIntegration:

    def test_bandit_finds_vulnerabilities(self):
        findings, err = _run_bandit(VULNERABLE_APP)
        assert err is None, f"Bandit error: {err.message}"
        assert len(findings) > 0, "Bandit found no vulnerabilities"

    def test_bandit_detects_hardcoded_password(self):
        findings, _ = _run_bandit(VULNERABLE_APP)
        rule_ids = {f.rule_id for f in findings}
        assert "B105" in rule_ids, "Bandit did not detect hardcoded password (B105)"

    def test_bandit_detects_sql_injection(self):
        findings, _ = _run_bandit(VULNERABLE_APP)
        rule_ids = {f.rule_id for f in findings}
        assert "B608" in rule_ids, "Bandit did not detect SQL injection (B608)"

    def test_bandit_detects_weak_hash(self):
        findings, _ = _run_bandit(VULNERABLE_APP)
        rule_ids = {f.rule_id for f in findings}
        assert "B303" in rule_ids or "B324" in rule_ids, (
            "Bandit did not detect weak hash (B303 or B324)"
        )

    def test_bandit_detects_shell_true(self):
        findings, _ = _run_bandit(VULNERABLE_APP)
        rule_ids = {f.rule_id for f in findings}
        assert "B602" in rule_ids, "Bandit did not detect shell=True (B602)"

    def test_bandit_detects_pickle(self):
        findings, _ = _run_bandit(VULNERABLE_APP)
        rule_ids = {f.rule_id for f in findings}
        assert "B301" in rule_ids, "Bandit did not detect pickle (B301)"

    def test_bandit_finding_format(self):
        findings, _ = _run_bandit(VULNERABLE_APP)
        for finding in findings:
            _validate_finding_format(finding)


# ══════════════════════════════════════════════════════════════════════
# 2. SEMGREP INTEGRATION  (FR-6)
# ══════════════════════════════════════════════════════════════════════

@pytest.mark.skipif(not _has_semgrep(), reason="Semgrep not installed")
class TestSemgrepIntegration:

    def test_semgrep_finds_vulnerabilities(self):
        findings, err = _run_semgrep(VULNERABLE_APP)
        assert err is None, f"Semgrep error: {err.message}"
        assert len(findings) > 0, "Semgrep found no vulnerabilities"

    def test_semgrep_detects_exec(self):
        findings, _ = _run_semgrep(VULNERABLE_APP)
        rule_ids = {f.rule_id for f in findings}
        assert any("exec" in rid for rid in rule_ids), (
            "Semgrep did not detect exec() usage"
        )

    def test_semgrep_detects_eval(self):
        findings, _ = _run_semgrep(VULNERABLE_APP)
        rule_ids = {f.rule_id for f in findings}
        assert any("eval" in rid for rid in rule_ids), (
            "Semgrep did not detect eval() usage"
        )

    def test_semgrep_finding_format(self):
        findings, _ = _run_semgrep(VULNERABLE_APP)
        for finding in findings:
            _validate_finding_format(finding)


# ══════════════════════════════════════════════════════════════════════
# 3. SECURE APP — FALSE POSITIVE CHECK
# ══════════════════════════════════════════════════════════════════════

@pytest.mark.skipif(not _has_bandit(), reason="Bandit not installed")
class TestSecureAppBandit:

    def test_no_high_severity_findings(self):
        findings, _ = _run_bandit(SECURE_APP)
        high_findings = [f for f in findings if f.severity in (Severity.high, Severity.critical)]
        assert len(high_findings) == 0, (
            f"Secure app has HIGH/CRITICAL findings: {high_findings}"
        )


@pytest.mark.skipif(not _has_semgrep(), reason="Semgrep not installed")
class TestSecureAppSemgrep:

    def test_no_high_severity_findings(self):
        findings, _ = _run_semgrep(SECURE_APP)
        high_findings = [f for f in findings if f.severity in (Severity.high, Severity.critical)]
        assert len(high_findings) == 0, (
            f"Secure app has HIGH/CRITICAL findings: {high_findings}"
        )


# ══════════════════════════════════════════════════════════════════════
# 4. FINDING NORMALISATION  (FR-10)
# ══════════════════════════════════════════════════════════════════════

class TestNormalisation:

    def test_normalise_bandit_sample(self, tmp_path):
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        (sandbox / "app.py").write_text("pass")
        sample = {
            "results": [
                {
                    "test_id": "B105",
                    "issue_text": "Possible hardcoded password",
                    "issue_severity": "LOW",
                    "filename": str(sandbox / "app.py"),
                    "line_number": 5,
                    "code": 'SECRET = "abc123"',
                }
            ]
        }
        findings = _normalise_bandit(sample, sandbox)
        assert len(findings) == 1
        _validate_finding_format(findings[0])
        assert findings[0].scanner == ScannerName.bandit
        assert findings[0].rule_id == "B105"

    def test_normalise_semgrep_sample(self, tmp_path):
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        (sandbox / "app.py").write_text("pass")
        sample = {
            "results": [
                {
                    "check_id": "python.lang.security.audit.exec-use",
                    "path": str(sandbox / "app.py"),
                    "start": {"line": 10},
                    "extra": {
                        "severity": "ERROR",
                        "message": "exec() detected",
                        "lines": "exec(user_input)",
                    },
                }
            ]
        }
        findings = _normalise_semgrep(sample, sandbox)
        assert len(findings) == 1
        _validate_finding_format(findings[0])
        assert findings[0].scanner == ScannerName.semgrep
        assert findings[0].severity == Severity.high


# ══════════════════════════════════════════════════════════════════════
# 5. SCANNER ERROR HANDLING  (NFR – Reliability)
# ══════════════════════════════════════════════════════════════════════

class TestErrorHandling:

    def test_bandit_not_found_is_error_not_exception(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PATH", str(tmp_path))
        findings, err = _run_bandit(tmp_path)
        assert err is not None
        assert err.scanner == "bandit"
        assert findings == []

    def test_semgrep_missing_rules_is_error(self, tmp_path, monkeypatch):
        import backend.scanners.sast as sast_module
        monkeypatch.setattr(sast_module, "_SEMGREP_RULES_DIR", tmp_path / "nonexistent")
        findings, err = _run_semgrep(tmp_path)
        assert err is not None
        assert "rules directory" in err.message.lower() or "not found" in err.message.lower()


# ══════════════════════════════════════════════════════════════════════
# 6. DETERMINISTIC FINDING IDs
# ══════════════════════════════════════════════════════════════════════

class TestDeterministicIds:

    def test_same_input_same_id(self):
        id1 = _deterministic_id("bandit", "B105", "app.py", 5)
        id2 = _deterministic_id("bandit", "B105", "app.py", 5)
        assert id1 == id2

    def test_different_input_different_id(self):
        id1 = _deterministic_id("bandit", "B105", "app.py", 5)
        id2 = _deterministic_id("bandit", "B105", "app.py", 6)
        assert id1 != id2

    def test_id_length(self):
        fid = _deterministic_id("bandit", "B105", "app.py", 5)
        assert len(fid) == 16


# ══════════════════════════════════════════════════════════════════════
# 7. RULE-ID EXPORT  (for Member 1)
# ══════════════════════════════════════════════════════════════════════

class TestRuleIdExport:

    def test_bandit_rule_ids_non_empty(self):
        assert len(BANDIT_RULE_IDS) > 0

    def test_bandit_rule_ids_format(self):
        for rid in BANDIT_RULE_IDS:
            assert rid.startswith("B"), f"Bandit rule '{rid}' should start with 'B'"

    def test_semgrep_rule_ids_non_empty(self):
        assert len(SEMGREP_RULE_IDS) > 0

    def test_semgrep_rule_ids_format(self):
        for rid in SEMGREP_RULE_IDS:
            assert "." in rid, f"Semgrep rule '{rid}' should contain dots"
