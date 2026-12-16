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

Dependencies without an exact ``==`` pin are reported as DEP-UNPINNED and
are not audited: the installed version is unknown. Only clean
``name==version`` lines are copied into the audited manifest, so options in
the upload (index URLs, includes, editable installs) never reach pip-audit.

Advisories do not carry CVSS data, so severity is a documented baseline:
high when no fixed version exists (no remediation available), otherwise
medium. The mapper may adjust severity per control.
"""
import json
import logging
import re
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
    MAX_LINE_CHARS,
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
UNPINNED_RULE_ID = "DEP-UNPINNED"

# name[extras]==version [; marker]. A wildcard version is not a pin.
_PINNED_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]{0,99})\s{0,5}(?:\[[A-Za-z0-9._, -]{0,200}\])?"
    r"\s{0,5}===?\s{0,5}([A-Za-z0-9][A-Za-z0-9.+!_-]{0,63})\s{0,5}(;[^#]{0,200})?$"
)
# Options that install nothing by themselves, or point at another manifest.
_IGNORED_OPTION_RE = re.compile(
    r"^(?:-r|-c|-i|-f|--(?:requirement|constraint|index-url|extra-index-url|"
    r"find-links|trusted-host|require-hashes|no-binary|only-binary|no-index|"
    r"prefer-binary|pre|hash))(?![A-Za-z])"
)


def _split_requirements(text: str) -> tuple:
    """Return (clean pinned requirement lines, [(line_number, unpinned)])."""
    pinned: list = []
    unpinned: list = []
    continued = False
    for number, raw in enumerate(text.splitlines(), start=1):
        was_continuation, continued = continued, raw.rstrip().endswith("\\")
        if was_continuation:
            continue  # --hash and similar tails of the previous line
        line = re.split(r"(?:^|\s)#", raw.rstrip().rstrip("\\"), maxsplit=1)[0]
        line = line.split(" --", 1)[0].strip()
        if not line or _IGNORED_OPTION_RE.match(line):
            continue
        match = _PINNED_RE.match(line) if len(line) <= MAX_LINE_CHARS else None
        if match:
            name, version, marker = match.groups()
            pinned.append(f"{name}=={version}{marker or ''}")
        else:
            unpinned.append((number, line))
    return pinned, unpinned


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
            pinned, unpinned = _split_requirements(text)
            findings.extend(self._unpinned(rel_path, number, line)
                            for number, line in unpinned[:MAX_FINDINGS])
            if pinned:
                findings.extend(self._audit(rel_path, "\n".join(pinned) + "\n"))
            if len(findings) >= MAX_FINDINGS:
                return findings[:MAX_FINDINGS]
        findings.sort(key=lambda f: (f.file_path, f.rule_id, f.line_number or 0))
        return findings

    def _unpinned(self, rel_path: str, line_number: int, line: str) -> Finding:
        # A requirement line can carry credentials in a URL: never echo those.
        evidence = re.sub(r"//[^/@\s]{1,200}@", "//[REDACTED]@", line)
        return Finding(
            id=make_finding_id(self.name, UNPINNED_RULE_ID, rel_path, line_number),
            scanner=self.name,
            rule_id=UNPINNED_RULE_ID,
            title="Dependency is not pinned to an exact version",
            severity=Severity.low,
            file_path=rel_path,
            line_number=line_number,
            evidence=_clean(evidence, MAX_EVIDENCE_CHARS),
        )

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
