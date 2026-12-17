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

import json
import shutil
import os
import stat
import zipfile
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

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
from backend.ingestion.upload import ingest_project
from backend.utils import paths, security
from backend.utils.security import ArchiveValidationError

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
    return shutil.which(os.environ.get("SEMGREP_BIN") or "semgrep") is not None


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


# ══════════════════════════════════════════════════════════════════════
# 8. UNTRUSTED UPLOADS CANNOT WEAKEN THE SCAN
# ══════════════════════════════════════════════════════════════════════

_NEW_SEMGREP_RULES = {
    "python.lang.security.audit.ssl-verify-false",
    "python.lang.security.audit.insecure-random-token",
    "python.lang.security.audit.open-redirect-or-ssrf",
    "python.lang.security.audit.path-traversal",
    "python.lang.security.audit.sensitive-logging",
}

_SHELL_CALL = "import subprocess\nsubprocess.call(cmd, shell=True)"


def _plant(root: Path, files: dict) -> Path:
    for name, content in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


@pytest.mark.skipif(not _has_bandit(), reason="Bandit not installed")
def test_uploaded_bandit_config_and_nosec_cannot_suppress(tmp_path):
    _plant(tmp_path, {
        ".bandit": "[bandit]\nskips: B404,B602\nexclude: ./app.py\n",
        "app.py": _SHELL_CALL + "  # nosec\n",
        "pkg.egg/hidden.py": _SHELL_CALL + "\n",
    })
    findings, err = _run_bandit(tmp_path)
    assert err is None
    assert {f.file_path for f in findings if f.rule_id == "B602"} == {
        "app.py", "pkg.egg/hidden.py"}


@pytest.mark.skipif(not _has_semgrep(), reason="Semgrep not installed")
def test_uploaded_ignore_files_and_nosemgrep_cannot_suppress(tmp_path):
    _plant(tmp_path, {
        ".semgrepignore": "*\n",
        ".gitignore": "*.py\n",
        "app.py": _SHELL_CALL + "  # nosemgrep\n",
        "tests/inner.py": _SHELL_CALL + "\n",  # ignored by Semgrep's defaults
    })
    findings, err = _run_semgrep(tmp_path)
    assert err is None, err and err.message
    hits = {f.file_path for f in findings if f.rule_id.endswith("subprocess-shell-true")}
    assert hits == {"app.py", "tests/inner.py"}
    assert (tmp_path / ".semgrepignore").read_text() == "*\n"  # upload untouched


@pytest.mark.skipif(not _has_semgrep(), reason="Semgrep not installed")
def test_new_rules_detect_planted_issues_with_local_ids_and_source_evidence():
    findings, err = _run_semgrep(VULNERABLE_APP)
    assert err is None, err and err.message
    by_rule = {f.rule_id: f for f in findings}
    assert _NEW_SEMGREP_RULES <= set(by_rule)
    assert set(by_rule) <= set(SEMGREP_RULE_IDS)  # ids match controls.json
    assert "verify=False" in by_rule["python.lang.security.audit.ssl-verify-false"].evidence


@pytest.mark.skipif(not _has_semgrep(), reason="Semgrep not installed")
def test_relative_semgrep_bin_works_and_empty_is_an_error(tmp_path):
    _plant(tmp_path, {"a.py": "x = 1\n"})
    _findings, err = _run_semgrep(tmp_path, semgrep_bin="  ")
    assert err is not None and "SEMGREP_BIN" in err.message
    _findings, err = _run_semgrep(tmp_path, semgrep_bin="./no-such-semgrep")
    assert err is not None and "not installed" in err.message


def test_semgrep_scanner_uses_configured_binary(tmp_path, monkeypatch):
    import backend.scanners.sast as sast_module

    seen = {}

    def fake_run(cmd, **kwargs):
        seen["bin"], seen["kwargs"] = cmd[0], kwargs
        raise FileNotFoundError

    monkeypatch.setattr(sast_module.subprocess, "run", fake_run)
    with pytest.raises(sast_module.ScannerFailure):
        sast_module.SemgrepScanner(30, semgrep_bin="/opt/sg/semgrep").scan(tmp_path)
    assert seen["bin"] == "/opt/sg/semgrep"
    assert not seen["kwargs"].get("shell")


def test_evidence_masking_covers_named_secrets():
    from backend.scanners.sast import _mask_secrets_in_evidence

    raw = "Sup3r" + "SecretPw!99"
    assert raw not in _mask_secrets_in_evidence(f'password = "{raw}"')


# ══════════════════════════════════════════════════════════════════════
# 9. INGESTION AND SANDBOX LIFECYCLE
# ══════════════════════════════════════════════════════════════════════

_RUN_ID = "a" * 32


@pytest.fixture
def roots(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "UPLOAD_DIR", tmp_path / "sandboxes")
    monkeypatch.setattr(paths, "WORKCOPIES_DIR", tmp_path / "workcopies")
    return tmp_path


def _zip(path: Path, entries) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in entries:
            zf.writestr(name, content)
    return path


def test_symlink_entry_is_rejected_before_extraction(roots):
    link = zipfile.ZipInfo("link.py")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    archive = _zip(roots / "a.zip", [("ok.py", "x = 1\n"), (link, "/etc/passwd")])
    with pytest.raises(ArchiveValidationError, match="Symlink"):
        ingest_project(archive, _RUN_ID)
    assert not paths.get_sandbox(_RUN_ID).exists()


@pytest.mark.parametrize("names", [
    ("app.py", "App.py"),
    ("pkg/a.py", "PKG/b.py"),
    ("thing", "thing/a.py"),
    ("dup.py", "dup.py"),
])
def test_colliding_entry_names_are_rejected(roots, names):
    with pytest.warns(UserWarning) if names[0] == names[1] else nullcontext():
        archive = _zip(roots / "a.zip", [(n, "x = 1\n") for n in names])
    with pytest.raises(ArchiveValidationError, match="Colliding"):
        ingest_project(archive, _RUN_ID)


def test_ingest_filters_noise_keeps_keys_and_uses_relative_paths(roots):
    archive = _zip(roots / "a.zip", [
        ("src/app.py", "x = 1\n"),
        ("src/logo.png", "png"),
        (".git/config", "[core]\n"),
        ("node_modules/x/index.js", "1\n"),
        ("certs/server.pem", "not a real key\n"),
    ])
    sandbox, tree = ingest_project(archive, _RUN_ID)
    kept = sorted(p.relative_to(sandbox).as_posix()
                  for p in sandbox.rglob("*") if p.is_file())
    assert kept == ["certs/server.pem", "src/app.py"]
    assert tree["stats"]["total_files"] == 2
    assert str(roots) not in json.dumps(tree)


def test_upload_limit_follows_settings(roots, monkeypatch):
    monkeypatch.setattr(security, "get_settings",
                        lambda: SimpleNamespace(max_upload_bytes=10))
    archive = _zip(roots / "a.zip", [("a.py", "x = 1\n")])
    with pytest.raises(ArchiveValidationError, match="limit"):
        ingest_project(archive, _RUN_ID)


def test_roots_derive_from_runs_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "_runs_dir", lambda: tmp_path)
    assert paths.sandbox_root() == (tmp_path / "sandboxes").resolve()
    assert paths.workcopy_root() == (tmp_path / "workcopies").resolve()


@pytest.mark.parametrize("bad", ["", ".", "..", "../x", "A" * 32, "a" * 31])
def test_run_paths_reject_bad_ids(roots, bad):
    for func in (paths.get_sandbox, paths.get_workcopy, paths.delete_workcopy):
        with pytest.raises(ArchiveValidationError):
            func(bad)


def test_workcopy_refuses_symlinks_and_strips_exec_bits(roots):
    sandbox = paths.create_sandbox(_RUN_ID)
    script = sandbox / "run.sh"
    script.write_text("echo\n")
    script.chmod(0o755)
    copy = paths.create_workcopy(sandbox)
    if os.name != "nt":
        assert not (copy / "run.sh").stat().st_mode & 0o111
    paths.delete_workcopy(_RUN_ID)
    assert not copy.exists() and script.exists()

    try:
        os.symlink(roots, sandbox / "out")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ArchiveValidationError, match="symlink"):
        paths.create_workcopy(sandbox)
