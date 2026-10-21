"""Dependency vulnerability scanner (pip-audit wrapper).

Audits pinned Python requirements files against public advisories. The
uploaded project is untrusted, so the wrapper:

- passes an argument list (never a shell string, never shell=True) and
  never reuses an uploaded filename as a command token: each manifest is
  copied into a private temp directory under a fixed name first;
- runs pip-audit with ``--no-deps --disable-pip`` so this scanner only
  reads the declared versions and queries the advisory service. It never
  installs, resolves or builds anything from the upload, which would be
  host code execution;
- runs in a neutral temp working directory and with a hard timeout;
- treats a missing/garbled pip-audit result as a ScannerFailure, so a
  broken audit is reported, never silently reported as "no findings".

Advisories do not carry CVSS data, so severity is a documented baseline:
high when no fixed version exists (no remediation available), otherwise
medium. The mapper may adjust severity per control.
"""
import json
import logging
import subprocess
import sys
import tempfile
from pathlib import Path

from backend.api.schemas import Finding, ScannerName, Severity
from backend.scanners._fs import (
    MAX_EVIDENCE_CHARS,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_FINDINGS,
    MAX_PATH_CHARS,
    read_text,
    walk_project,
)
from backend.scanners.base import BaseScanner, Deadline, ScannerFailure, make_finding_id

logger = logging.getLogger(__name__)

PIP_AUDIT_MODULE = "pip_audit"
TEMP_MANIFEST_NAME = "requirements.txt"  # fixed: never an uploaded filename
AUDIT_INCOMPLETE = "Dependency audit could not be completed"
AUDIT_TIMEOUT = "Dependency scanner timed out"


def _is_requirements_file(filename: str) -> bool:
    lowered = filename.lower()
    return lowered.endswith(".txt") and "requirements" in lowered


def _clean(value: str, limit: int) -> str:
    return " ".join(str(value).split())[:limit]


class DependencyScanner(BaseScanner):
    name = ScannerName.pip_audit

    def scan(self, project_path: Path) -> list:
        deadline = Deadline(self.timeout_seconds)
        root = str(project_path)
        findings: list = []

        accept = _is_requirements_file
        for rel_path, full_path, _filename in walk_project(
            root,
            deadline,
            max_files=MAX_FILES,
            max_path_chars=MAX_PATH_CHARS,
            accept=accept,
        ):
            deadline.check()
            text = read_text(full_path, MAX_FILE_BYTES)
            if text is None:
                continue
            findings.extend(self._audit(rel_path, text))
            if len(findings) >= MAX_FINDINGS:
                return findings[:MAX_FINDINGS]
        findings.sort(key=lambda f: (f.file_path, f.rule_id))
        return findings

    def _audit(self, rel_path: str, manifest_text: str) -> list:
        """Copy the manifest to a private temp dir and run pip-audit on it."""
        with tempfile.TemporaryDirectory(prefix="complai-dep-") as tmp:
            manifest = Path(tmp) / TEMP_MANIFEST_NAME
            manifest.write_text(manifest_text, encoding="utf-8")
            cmd = [
                sys.executable, "-m", PIP_AUDIT_MODULE,
                "-r", str(manifest),
                "--no-deps",       # no resolution / no install of uploads
                "--disable-pip",   # never invoke pip on the host
                "--progress-spinner", "off",
                "--format", "json",
            ]
            try:
                completed = subprocess.run(
                    cmd,
                    cwd=tmp,
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                raise ScannerFailure(AUDIT_TIMEOUT) from None
            except OSError:
                logger.exception("pip-audit could not be started")
                raise ScannerFailure(AUDIT_INCOMPLETE) from None
        return self._to_findings(rel_path, completed.stdout)

    def _to_findings(self, rel_path: str, raw_output: str) -> list:
        if not raw_output or not raw_output.strip():
            logger.warning("pip-audit produced no JSON output")
            raise ScannerFailure(AUDIT_INCOMPLETE)
        try:
            payload = json.loads(raw_output)
        except (json.JSONDecodeError, TypeError):
            logger.warning("pip-audit output was not valid JSON")
            raise ScannerFailure(AUDIT_INCOMPLETE) from None
        if not isinstance(payload, dict):
            raise ScannerFailure(AUDIT_INCOMPLETE)

        findings: list = []
        seen: set = set()
        for dep in payload.get("dependencies") or []:
            if not isinstance(dep, dict):
                continue
            name = _clean(dep.get("name", ""), 100)
            version = _clean(dep.get("version", ""), 50)
            if not name:
                continue
            for vuln in dep.get("vulns") or []:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = _clean(vuln.get("id", ""), 128)
                key = (name, version, vuln_id)
                if not vuln_id or key in seen:
                    continue
                seen.add(key)
                findings.append(self._finding(rel_path, name, version, vuln, vuln_id))
        return findings

    def _finding(self, rel_path: str, name: str, version: str,
                 vuln: dict, vuln_id: str) -> Finding:
        fixes = sorted(_clean(f, 40) for f in (vuln.get("fix_versions") or []) if f)
        aliases = vuln.get("aliases") or []
        cve = next(
            (_clean(a, 40) for a in aliases
             if isinstance(a, str) and a.upper().startswith("CVE-")),
            "",
        )
        severity = Severity.medium if fixes else Severity.high
        evidence = f"{name}=={version}"
        if cve:
            evidence += f"; {cve}"
        if fixes:
            evidence += "; fix: " + ", ".join(fixes)
        return Finding(
            id=make_finding_id(self.name, vuln_id, rel_path, None),
            scanner=self.name,
            rule_id=vuln_id,
            title=_clean(f"{name} {version} has a known vulnerability", 200),
            severity=severity,
            file_path=rel_path,
            line_number=None,
            evidence=_clean(evidence, MAX_EVIDENCE_CHARS),
        )
