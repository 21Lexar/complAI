"""Hardcoded-secret scanner (custom regex + entropy checks).

Uploaded projects are untrusted input, so:
- ReDoS-safe: every quantifier is bounded, there is no nested repetition, and
  lines longer than MAX_LINE_CHARS are never matched.
- Resource caps: file size, file count and finding count are limited, and a
  cooperative Deadline is checked per file and every few hundred lines.
- Symlinks, FIFOs and other non-regular files are never opened.
- Secret values are masked before they reach Finding.evidence.
"""
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from backend.api.schemas import Finding, ScannerName, Severity
from backend.scanners._fs import (
    DEADLINE_CHECK_EVERY,
    MAX_EVIDENCE_CHARS,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_FINDINGS,
    MAX_LINE_CHARS,
    MAX_PATH_CHARS,
    read_text,
    should_skip_file,
    walk_project,
)
from backend.scanners.base import BaseScanner, Deadline, make_finding_id

ENTROPY_THRESHOLD = 4.3
REDACTED = "[REDACTED]"

ENV_LIKE_SUFFIXES = (".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml")

_PLACEHOLDER_HINTS = (
    "your", "example", "changeme", "change-me", "change_me", "placeholder",
    "dummy", "sample", "xxxx", "****", "<", ">", "${", "{{", "%(", "todo",
    "redacted", "insert", "replace",
)


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(hint in lowered for hint in _PLACEHOLDER_HINTS):
        return True
    if lowered.startswith("{") and lowered.endswith("}"):
        return True  # f-string / template variable, not a literal secret
    return len(set(lowered)) <= 2  # "aaaaaaaa", "00000000"


def _shannon_entropy(value: str) -> float:
    counts = Counter(value)
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _not_placeholder(value: str) -> bool:
    return not _looks_like_placeholder(value)


def _is_high_entropy(value: str) -> bool:
    return (
        not _looks_like_placeholder(value)
        and any(ch.isdigit() for ch in value)
        and any(ch.isalpha() for ch in value)
        and _shannon_entropy(value) >= ENTROPY_THRESHOLD
    )


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: Severity
    pattern: "re.Pattern[str]"
    group: int = 0  # regex group that holds the secret value
    validator: Optional[Callable[[str], bool]] = None
    env_only: bool = False  # only for .env / .ini / .yml style files
    fallback: bool = False  # only if no other rule matched the line


_KEY = (
    r"(?:password|passwd|pwd|secret[_-]?key|secret|api[_-]?key|auth[_-]?token|access[_-]?token"
    r"|access[_-]?key|private[_-]?key|client[_-]?secret|token)"
)
# optional closing quote, optional ': type' annotation, then ':' or '='
_SEP = r"[\"']?(?:\s{0,2}:\s{0,2}\w{1,30})?\s{0,5}[:=]\s{0,5}"

RULES: tuple = (
    Rule("SECRET-PRIVATE-KEY", "Private key committed to source", Severity.critical,
         re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    Rule("SECRET-AWS-KEY", "AWS access key ID in source", Severity.critical,
         re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("SECRET-GITHUB-TOKEN", "GitHub token in source", Severity.high,
         re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    Rule("SECRET-SLACK-TOKEN", "Slack token in source", Severity.high,
         re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,100}")),
    Rule("SECRET-GOOGLE-API-KEY", "Google API key in source", Severity.high,
         re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")),
    Rule("SECRET-STRIPE-KEY", "Stripe live key in source", Severity.critical,
         re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,99}\b")),
    Rule("SECRET-JWT", "JSON Web Token in source", Severity.medium,
         re.compile(r"\beyJ[A-Za-z0-9_-]{10,500}\.eyJ[A-Za-z0-9_-]{10,500}\.[A-Za-z0-9_-]{10,500}")),
    Rule("SECRET-HARDCODED-CREDENTIAL", "Hardcoded password, key or token", Severity.high,
         re.compile(_KEY + _SEP + r"[\"']([^\"'\s]{8,200})[\"']", re.IGNORECASE),
         group=1, validator=_not_placeholder),
    Rule("SECRET-ENV-CREDENTIAL", "Credential value stored in a config file", Severity.high,
         re.compile(
             r"^\s{0,10}(?:export\s{1,5})?[A-Za-z0-9_.-]{0,60}" + _KEY
             + r"\s{0,5}[=:]\s{0,5}([^\s\"'#]{8,200})\s{0,5}$",
             re.IGNORECASE),
         group=1, validator=_not_placeholder, env_only=True),
    Rule("SECRET-HIGH-ENTROPY", "High-entropy string literal (possible secret)", Severity.medium,
         re.compile(r"[\"']([A-Za-z0-9+/=_-]{32,200})[\"']"),
         group=1, validator=_is_high_entropy, fallback=True),
)


def _match_line(line: str, env_like: bool) -> tuple:
    """Return (rules that matched, spans of secret values to mask)."""
    matched: dict = {}
    spans: list = []
    for rule in RULES:
        if rule.env_only and not env_like:
            continue
        if rule.fallback and matched:
            continue
        for match in rule.pattern.finditer(line):
            value = match.group(rule.group)
            if rule.validator is not None and not rule.validator(value):
                continue
            spans.append(match.span(rule.group))
            matched.setdefault(rule.rule_id, rule)
    return list(matched.values()), spans


def _mask_line(line: str, spans: list) -> str:
    """Replace every secret span with [REDACTED]; never returns a raw secret."""
    merged: list = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    masked = line
    for start, end in reversed(merged):
        masked = masked[:start] + REDACTED + masked[end:]
    masked = masked.strip()
    if len(masked) > MAX_EVIDENCE_CHARS:
        masked = masked[: MAX_EVIDENCE_CHARS - 3] + "..."
    return masked


def _is_env_like(filename: str) -> bool:
    lowered = filename.lower()
    return lowered.startswith(".env") or lowered.endswith(ENV_LIKE_SUFFIXES)


class SecretsScanner(BaseScanner):
    name = ScannerName.custom

    def scan(self, project_path: Path) -> list:
        deadline = Deadline(self.timeout_seconds)
        findings: list = []
        root = str(project_path)

        for rel_path, full_path, filename in walk_project(
            root,
            deadline,
            max_files=MAX_FILES,
            max_path_chars=MAX_PATH_CHARS,
            accept=lambda name: not should_skip_file(name),
        ):
            text = read_text(full_path, MAX_FILE_BYTES)
            if text is None:
                continue
            findings.extend(
                self._scan_text(rel_path, text, _is_env_like(filename), deadline)
            )
            if len(findings) >= MAX_FINDINGS:
                return findings[:MAX_FINDINGS]
        return findings

    def _scan_text(self, rel_path: str, text: str, env_like: bool, deadline: Deadline) -> list:
        findings: list = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if line_number % DEADLINE_CHECK_EVERY == 0:
                deadline.check()
            if len(line) > MAX_LINE_CHARS or not line.strip():
                continue
            rules, spans = _match_line(line, env_like)
            if not rules:
                continue
            evidence = _mask_line(line, spans)
            for rule in rules:
                findings.append(
                    Finding(
                        id=make_finding_id(self.name, rule.rule_id, rel_path, line_number),
                        scanner=self.name,
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        file_path=rel_path,
                        line_number=line_number,
                        evidence=evidence,
                    )
                )
        return findings