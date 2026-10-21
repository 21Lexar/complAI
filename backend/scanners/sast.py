"""
backend/scanners/sast.py
=========================
Bandit and Semgrep integration for Compl-AI.

Owner  : Member 2 (Ingestion & SAST)
PRD refs: FR-5, FR-6, FR-10, SR-9, SR-10
SSD concepts:
    - Week 6 – Injection prevention
        Scanners are invoked with explicit argument lists
        (subprocess.run([...])), NEVER with shell=True, and filenames
        from the archive are NEVER interpolated into command strings.
    - Week 8 – Supply-chain defence
        Semgrep uses only LOCAL, PINNED rule files shipped with the
        repo (--config path/to/rules).  No rule packs are fetched from
        the internet at scan time.
    - NFR – Reliability
        A scanner timeout or non-zero exit code is captured as a
        scanner-level error, never crashes the pipeline.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.api.schemas import (
    Finding,
    ScannerError,
    ScannerName,
    ScanResult,
    Severity,
)
from backend.scanners.base import BaseScanner, ScannerFailure, make_finding_id
from backend.utils.paths import relative_to_sandbox

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────────────────────────────

SCANNER_TIMEOUT: int = 120

MAX_FINDINGS: int = 1_000

_BANDIT_SEVERITY: Dict[str, Severity] = {
    "LOW": Severity.low,
    "MEDIUM": Severity.medium,
    "HIGH": Severity.high,
}

_SEMGREP_SEVERITY: Dict[str, Severity] = {
    "INFO": Severity.low,
    "WARNING": Severity.medium,
    "ERROR": Severity.high,
}

_SEMGREP_RULES_DIR: Path = (
    Path(__file__).resolve().parent.parent.parent / "semgrep_rules"
)


# ──────────────────────────────────────────────────────────────────────
# BaseScanner implementations
# ──────────────────────────────────────────────────────────────────────

class BanditScanner(BaseScanner):
    name = ScannerName.bandit

    def scan(self, project_path: Path) -> list[Finding]:
        findings, err = _run_bandit(project_path, timeout=self.timeout_seconds)
        if err is not None:
            raise ScannerFailure(err.message)
        return findings


class SemgrepScanner(BaseScanner):
    name = ScannerName.semgrep

    def scan(self, project_path: Path) -> list[Finding]:
        findings, err = _run_semgrep(project_path, timeout=self.timeout_seconds)
        if err is not None:
            raise ScannerFailure(err.message)
        return findings


# ──────────────────────────────────────────────────────────────────────
# Public convenience API
# ──────────────────────────────────────────────────────────────────────

def run_sast(sandbox: Path) -> ScanResult:
    """Run Bandit and Semgrep on the project in *sandbox*.

    Returns a ``ScanResult`` containing normalised findings and any
    scanner errors.  A scanner failure NEVER raises an exception; it is
    recorded as a ``ScannerError`` (NFR – Reliability).
    """
    all_findings: list[Finding] = []
    all_errors: list[ScannerError] = []
    sandbox = sandbox.resolve()

    bandit_findings, bandit_err = _run_bandit(sandbox)
    if bandit_err:
        all_errors.append(bandit_err)
    all_findings.extend(bandit_findings)

    semgrep_findings, semgrep_err = _run_semgrep(sandbox)
    if semgrep_err:
        all_errors.append(semgrep_err)
    all_findings.extend(semgrep_findings)

    logger.info(
        "SAST complete: %d findings, %d errors",
        len(all_findings), len(all_errors),
    )
    return ScanResult(findings=all_findings, errors=all_errors)


# ──────────────────────────────────────────────────────────────────────
# Bandit runner
# ──────────────────────────────────────────────────────────────────────

def _run_bandit(
    sandbox: Path,
    *,
    timeout: int = SCANNER_TIMEOUT,
) -> Tuple[List[Finding], Optional[ScannerError]]:
    """Execute Bandit and return normalised findings.

    SR-9: argument list only, no shell, no filename interpolation.
    """
    cmd = [
        "bandit",
        "-r",
        "-f", "json",
        "-l",
        "--exit-zero",
        str(sandbox),
    ]

    logger.debug("Running Bandit: %s", " ".join(cmd))

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return [], ScannerError(
            scanner=ScannerName.bandit,
            message="Bandit is not installed or not on PATH. "
                    "Install with: pip install bandit",
        )
    except subprocess.TimeoutExpired:
        return [], ScannerError(
            scanner=ScannerName.bandit,
            message=f"Bandit timed out after {timeout}s.",
        )
    except Exception as exc:
        return [], ScannerError(
            scanner=ScannerName.bandit,
            message=f"Unexpected error: {exc}"[:300],
        )

    if not proc.stdout.strip():
        if proc.stderr.strip():
            return [], ScannerError(
                scanner=ScannerName.bandit,
                message=proc.stderr.strip()[:300],
            )
        return [], None

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], ScannerError(
            scanner=ScannerName.bandit,
            message=f"Failed to parse Bandit JSON output: {exc}"[:300],
        )

    findings = _normalise_bandit(data, sandbox)
    return findings, None


def _normalise_bandit(
    data: Dict[str, Any], sandbox: Path
) -> List[Finding]:
    """Convert Bandit JSON results into Finding objects."""
    findings: List[Finding] = []

    for result in data.get("results", []):
        abs_path = Path(result.get("filename", ""))
        try:
            rel_path = relative_to_sandbox(abs_path, sandbox)
        except (ValueError, RuntimeError):
            rel_path = result.get("filename", "unknown")

        severity = _BANDIT_SEVERITY.get(
            result.get("issue_severity", "").upper(), Severity.medium
        )

        raw_line = result.get("line_number", 0)
        line_number = raw_line if raw_line and raw_line > 0 else None

        rule_id = result.get("test_id", "unknown")
        title = _truncate(result.get("issue_text", "Bandit finding"), 200)
        file_path = _truncate(str(rel_path), 500) or "unknown"

        evidence = _mask_secrets_in_evidence(_truncate(
            result.get("code", result.get("issue_text", "")),
            max_len=500,
        ))
        evidence = _truncate(evidence, 500)

        finding = Finding(
            id=make_finding_id(ScannerName.bandit, rule_id, file_path, line_number),
            scanner=ScannerName.bandit,
            rule_id=rule_id,
            title=title,
            severity=severity,
            file_path=file_path,
            line_number=line_number,
            evidence=evidence,
        )
        findings.append(finding)
        if len(findings) >= MAX_FINDINGS:
            break

    return findings


# ──────────────────────────────────────────────────────────────────────
# Semgrep runner
# ──────────────────────────────────────────────────────────────────────

def _run_semgrep(
    sandbox: Path,
    *,
    timeout: int = SCANNER_TIMEOUT,
) -> Tuple[List[Finding], Optional[ScannerError]]:
    """Execute Semgrep with LOCAL pinned rules and return normalised
    findings.

    SR-9 : argument list only, no shell.
    SR-10: --config points to a local directory; --no-autofix and
           --metrics=off ensure no internet access at scan time.
    """
    rules_dir = _SEMGREP_RULES_DIR

    if not rules_dir.exists():
        return [], ScannerError(
            scanner=ScannerName.semgrep,
            message=f"Local Semgrep rules directory not found: {rules_dir}. "
                    f"Create it and add .yaml rule files."[:300],
        )

    cmd = [
        "semgrep",
        "--config", str(rules_dir),
        "--json",
        "--no-autofix",
        "--metrics", "off",
        "--disable-version-check",
        "--quiet",
        str(sandbox),
    ]

    logger.debug("Running Semgrep: %s", " ".join(cmd))

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return [], ScannerError(
            scanner=ScannerName.semgrep,
            message="Semgrep is not installed or not on PATH. "
                    "Install with: pip install semgrep",
        )
    except subprocess.TimeoutExpired:
        return [], ScannerError(
            scanner=ScannerName.semgrep,
            message=f"Semgrep timed out after {timeout}s.",
        )
    except Exception as exc:
        return [], ScannerError(
            scanner=ScannerName.semgrep,
            message=f"Unexpected error: {exc}"[:300],
        )

    if not proc.stdout.strip():
        if proc.returncode != 0 and proc.stderr.strip():
            return [], ScannerError(
                scanner=ScannerName.semgrep,
                message=proc.stderr.strip()[:300],
            )
        return [], None

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], ScannerError(
            scanner=ScannerName.semgrep,
            message=f"Failed to parse Semgrep JSON output: {exc}"[:300],
        )

    findings = _normalise_semgrep(data, sandbox)
    return findings, None


def _normalise_semgrep(
    data: Dict[str, Any], sandbox: Path
) -> List[Finding]:
    """Convert Semgrep JSON results into Finding objects."""
    findings: List[Finding] = []

    for result in data.get("results", []):
        abs_path = Path(result.get("path", ""))
        try:
            rel_path = relative_to_sandbox(abs_path, sandbox)
        except (ValueError, RuntimeError):
            rel_path = result.get("path", "unknown")

        severity_raw = (
            result.get("extra", {}).get("severity", "WARNING").upper()
        )
        severity = _SEMGREP_SEVERITY.get(severity_raw, Severity.medium)

        rule_id = result.get("check_id", "unknown")
        message = result.get("extra", {}).get("message", "Semgrep finding")
        raw_line = result.get("start", {}).get("line", 0)
        line_number = raw_line if raw_line and raw_line > 0 else None

        evidence_lines = result.get("extra", {}).get("lines", "")
        evidence_raw = evidence_lines if evidence_lines else message

        title = _truncate(message, 200)
        file_path = _truncate(str(rel_path), 500) or "unknown"
        evidence = _mask_secrets_in_evidence(
            _truncate(str(evidence_raw), max_len=500)
        )
        evidence = _truncate(evidence, 500)

        finding = Finding(
            id=make_finding_id(ScannerName.semgrep, rule_id, file_path, line_number),
            scanner=ScannerName.semgrep,
            rule_id=rule_id,
            title=title,
            severity=severity,
            file_path=file_path,
            line_number=line_number,
            evidence=evidence,
        )
        findings.append(finding)
        if len(findings) >= MAX_FINDINGS:
            break

    return findings


# ──────────────────────────────────────────────────────────────────────
# Shared helpers
# ──────────────────────────────────────────────────────────────────────

def _deterministic_id(
    scanner: str, rule_id: str, file_path: str, line: int
) -> str:
    """Backward-compatible wrapper around make_finding_id.

    Kept so existing tests can import it directly.
    """
    scanner_enum = ScannerName(scanner)
    line_or_none = line if line and line > 0 else None
    return make_finding_id(scanner_enum, rule_id, str(file_path), line_or_none)


def _truncate(text: str, max_len: int = 500) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


_SECRET_VALUE_RE = re.compile(
    r"""(?<=['"])           # preceded by opening quote
    [A-Za-z0-9+/=_\-]{12,} # 12+ chars of base64 / hex / token-like content
    (?=['"])                # followed by closing quote
    """,
    re.VERBOSE,
)

_KNOWN_PREFIX_RE = re.compile(
    r"(ghp_|gho_|github_pat_|sk-|pk_live_|pk_test_|AKIA)"
    r"[A-Za-z0-9+/=_\-]+",
)


def _mask_secrets_in_evidence(text: str) -> str:
    """Replace values that look like secrets with a masked placeholder (SR-11)."""
    text = _KNOWN_PREFIX_RE.sub(
        lambda m: m.group()[:4] + "****" + m.group()[-2:], text
    )
    text = _SECRET_VALUE_RE.sub(
        lambda m: m.group()[:3] + "****" + m.group()[-2:] if len(m.group()) > 8 else m.group(),
        text,
    )
    return text


# ──────────────────────────────────────────────────────────────────────
# Rule-ID export for Member 1 (Compliance Engine)
# ──────────────────────────────────────────────────────────────────────

BANDIT_RULE_IDS: List[str] = [
    "B102",  # exec_used
    "B103",  # set_bad_file_permissions
    "B104",  # hardcoded_bind_all_interfaces
    "B105",  # hardcoded_password_string
    "B106",  # hardcoded_password_funcarg
    "B107",  # hardcoded_password_default
    "B108",  # hardcoded_tmp_directory
    "B110",  # try_except_pass
    "B201",  # flask_debug_true
    "B301",  # pickle
    "B302",  # marshal
    "B303",  # md5 / sha1 usage (weak hash) – older Bandit
    "B304",  # DES usage (weak cipher)
    "B305",  # cipher with no integrity
    "B311",  # random (standard pseudo-random generators)
    "B324",  # hashlib weak hash (md5/sha1) – Bandit >= 1.8
    "B501",  # request_with_no_cert_validation
    "B506",  # yaml_load (unsafe)
    "B602",  # subprocess_popen_with_shell_equals_true
    "B603",  # subprocess_without_shell_equals_true
    "B604",  # any_other_function_with_shell_equals_true
    "B605",  # start_process_with_a_shell
    "B607",  # start_process_with_partial_path
    "B608",  # hardcoded_sql_expressions
]

SEMGREP_RULE_IDS: List[str] = [
    "python.lang.security.audit.exec-use",
    "python.lang.security.audit.eval-use",
    "python.lang.security.deserialization.avoid-pickle",
    "python.django.security.audit.debug-true",
    "python.flask.security.audit.debug-true",
    "python.lang.security.audit.hardcoded-password",
    "python.lang.security.audit.weak-hash",
    "python.lang.security.injection.sql-injection",
    "python.lang.security.audit.subprocess-shell-true",
    "python.lang.security.audit.insecure-yaml-load",
]
