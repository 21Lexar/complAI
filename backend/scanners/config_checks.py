"""Configuration-weakness scanner (custom regex rules).

Looks for insecure settings that are PRESENT in config-like files:
debug mode enabled, wildcard CORS, default credentials, TLS/secure-cookie
settings switched off, and plain-HTTP endpoints. Missing hardening is NOT
reported here; what code cannot prove is later marked "manual review" by
the compliance mapper, never "pass".

Uploaded projects are untrusted input, so the same hardening as
SecretsScanner applies: ReDoS-safe regexes (bounded quantifiers, no
nested repetition), lines longer than MAX_LINE_CHARS are never matched,
resource caps on files and findings, a cooperative Deadline, and only
regular files are opened (lstat check, symlinks and binaries skipped).
The sorted walk keeps scan order deterministic so Finding IDs are stable
across rescans (the before/after comparison reuses them).

ConfigScanner reuses the shared file-walking limits and text-reading
guards in backend/scanners/_fs.py so both custom scanners behave
identically on hostile input. Overlap with SecretsScanner (hardcoded
credentials) is accepted:
a default credential is a config weakness AND a secret; the mapper can
use both findings as evidence for different controls.
"""
import ast
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlsplit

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
    walk_project,
)
from backend.scanners.base import BaseScanner, Deadline, make_finding_id

# --------------------------------------------------------------- file scope
CONFIG_CODE_FILES = frozenset(
    {"settings.py", "config.py", "app.py", "main.py", "manage.py", "conf.py"}
)
CONFIG_SUFFIXES = (
    ".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml",
    ".json", ".toml", ".xml",
)

# Exact values (case-insensitive) that trigger CONFIG-DEFAULT-CREDENTIAL.
WEAK_VALUES = frozenset(
    {"admin", "admin123", "root", "root123", "password", "password1",
     "password123", "passwd", "secret", "toor", "default", "changeme",
     "changeit", "1234", "12345", "123456", "1234567", "12345678",
     "123456789", "qwerty", "letmein"}
)


def _is_config_like(filename: str) -> bool:
    lowered = filename.lower()
    return (
        lowered in CONFIG_CODE_FILES
        or lowered.startswith(".env")
        or lowered.endswith(CONFIG_SUFFIXES)
        or "config" in lowered
        or "settings" in lowered
        or "compose" in lowered
        or lowered in ("dockerfile", "dockerfile.prod", "dockerfile.dev")
        or lowered.endswith(".dockerfile")
    )


def _is_weak_value(value: str) -> bool:
    return value.lower() in WEAK_VALUES


def _is_insecure_http_url(url: str) -> bool:
    """True unless the URL is a clearly local/test/example address."""
    lowered = url.lower()
    try:
        if ipaddress.ip_address(urlsplit(url).hostname or "").is_unspecified:
            return False  # the all-interfaces address: a bind, not a remote
    except ValueError:
        pass  # a host name, or not parseable
    blocked = ("localhost", "127.0.0.1", "example",
               "test", "host.docker.internal")
    return not any(hint in lowered for hint in blocked)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: Severity
    pattern: "re.Pattern[str]"
    group: int = 0  # regex group holding the value a validator judges
    validator: Optional[Callable[[str], bool]] = None


# ---------------------------------------------------------------- rules
# Every regex below uses bounded quantifiers ({0,n}) and no nested
# repetition, so no rule can backtrack catastrophically on a hostile line;
# matching runs only on lines up to MAX_LINE_CHARS anyway.
RULES: tuple = (
    Rule("CONFIG-DEBUG-MODE", "Debug mode enabled in configuration", Severity.high,
         re.compile(
             r"(?im)^.{0,25}?(?:\b|_)DEBUG(?:[_-]?MODE)?\b[\"']?"
             r"\s{0,10}[:=]\s{0,10}[\"']?(?:true|1|yes|on|enabled)\b"
         )),
    Rule("CONFIG-OPEN-CORS", "Permissive wildcard CORS configuration", Severity.high,
         re.compile(
             r"(?i)(?:"
             r"allow_origins?\s{0,5}[:=]\s{0,5}[\"']\*[\"']"
             r"|allow_origins?\s{0,5}=\s{0,5}[\(\[\{]\s{0,5}[\"']\*[\"']"
             r"|allow_origin_regex\s{0,5}[:=]\s{0,5}[\"'](?:\*|\.\*)[\"']"
             r"|access[-_]?control[-_]?allow[-_]?origin[\"']?\s{0,5}[:=]"
             r"\s{0,5}[\"']?\*[\"']?(?:\s|[,;\)\}]|$)"
             r"|\borigins?\b[\"']?\s{0,5}[:=]\s{0,5}[\"']\*[\"']"
             r"|allowed[-_]?origins?[\w.\-]{0,10}\s{0,5}[:=]\s{0,5}[\"']?\*[\"']?\s{0,5}$"
             r")"
         )),
    Rule("CONFIG-DEFAULT-CREDENTIAL",
         "Default or weak credential value set in config", Severity.high,
         re.compile(
             r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|auth[_-]?token"
             r"|access[_-]?token|client[_-]?secret|token)[\"']?"
             r"\s{0,5}[:=]\s{0,5}[\"']?"
             r"([A-Za-z0-9_.@#$%^&*+!=~-]{1,60})[\"']?"
         ),
         group=1, validator=_is_weak_value),
    Rule("CONFIG-INSECURE-TLS-SETTING",
         "Production security setting explicitly disabled", Severity.medium,
         re.compile(
             r"(?i)(?:"
             r"(?:session|csrf)[-_]?cookie[-_]?secure\s{0,5}[:=]"
             r"\s{0,5}[\"']?(?:false|0|no|off)\b[\"']?"
             r"|secure[-_]?ssl[-_]?redirect\s{0,5}[:=]"
             r"\s{0,5}[\"']?(?:false|0|no|off)\b[\"']?"
             r"|secure[-_]?hsts[-_]?seconds\s{0,5}[:=]\s{0,5}[\"']?0\b[\"']?"
             r"|ssl[-_]?(?:enabled|verify|required)\s{0,5}[:=]"
             r"\s{0,5}[\"']?(?:false|0|no|off|disabled?)\b[\"']?"
             r"|(?:enable|use)[-_]?ssl\s{0,5}[:=]"
             r"\s{0,5}[\"']?(?:false|0|no|off|disabled?)\b[\"']?"
             r")"
         )),
    Rule("CONFIG-PLAIN-ENDPOINT",
         "Plain HTTP endpoint configured for an external service", Severity.medium,
         re.compile(
             r"(?i)\b\w*(?:url|endpoint)\b[\"']?\s{0,10}[:=]\s{0,10}"
             r"[\"']?http://[A-Za-z0-9.\-]{1,80}[^\s\"']{0,80}[\"']?"
         ),
         group=0, validator=_is_insecure_http_url),
)


def _match_line(line: str) -> list:
    """Rules whose pattern matches this line (one finding per rule_id)."""
    matched: dict = {}
    for rule in RULES:
        for match in rule.pattern.finditer(line):
            if rule.validator is not None and not rule.validator(
                match.group(rule.group)
            ):
                continue
            matched.setdefault(rule.rule_id, rule)
    return list(matched.values())


REDACTED = "[REDACTED]"

# Evidence masking (security invariant: never expose raw secrets in
# findings). Both regexes are bounded and run only on lines up to
# MAX_LINE_CHARS, like the rules above.
# 1. The value of any credential-like key, quoted or not, including
#    JSON/YAML-quoted keys:  "password": "x",  PASSWORD=x,  token: x
_CREDENTIAL_VALUE_RE = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|auth[_-]?token"
    r"|access[_-]?token|access[_-]?key|client[_-]?secret|token)[\"']?"
    r"\s{0,5}[:=]\s{0,5}[\"']?)([^\s\"',;]{1,200})"
)
# 2. Credentials embedded in a URL:  scheme://user:pass@host
_URL_USERINFO_RE = re.compile(
    r"(?i)(\b[a-z][a-z0-9+.\-]{0,20}://)[^\s/@\"']{1,200}@"
)


def _mask_evidence(line: str) -> str:
    masked = _CREDENTIAL_VALUE_RE.sub(lambda m: m.group(1) + REDACTED, line)
    return _URL_USERINFO_RE.sub(lambda m: m.group(1) + REDACTED + "@", masked)


def _make_evidence(line: str) -> str:
    """Whole normalized line, bounded, with credential values masked."""
    evidence = " ".join(_mask_evidence(line).split())
    if len(evidence) > MAX_EVIDENCE_CHARS:
        evidence = evidence[: MAX_EVIDENCE_CHARS - 3] + "..."
    return evidence


# Files in which a line starting with "#" is a comment (not JSON or XML).
_HASH_COMMENT_HINTS = (".py", ".env", ".ini", ".cfg", ".conf", ".properties",
                       ".yml", ".yaml", ".toml", "dockerfile")


def _docstring_lines(lines: list) -> set:
    """Line numbers taken up entirely by a bare string (docstring)."""
    try:
        # Rejoined so that ast numbers the lines the same way splitlines did.
        tree = ast.parse("\n".join(lines))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()  # cannot tell: scan every line
    skipped: set = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            continue
        first, last = lines[node.lineno - 1].strip(), lines[node.end_lineno - 1].strip()
        # Never skip a line that also carries code.
        if first.lstrip("rRuUbB").startswith(('"', "'")) and last.endswith(('"', "'")):
            skipped.update(range(node.lineno, node.end_lineno + 1))
    return skipped


def _inactive_lines(rel_path: str, lines: list) -> set:
    """Comments and docstrings configure nothing, so they are not reported.

    The secrets scanner still reads them: a secret in a comment is leaked.
    """
    lowered = rel_path.lower()
    name = lowered.rsplit("/", 1)[-1]
    if not (name.endswith(_HASH_COMMENT_HINTS) or name.startswith((".env", "dockerfile"))):
        return set()
    skipped = {number for number, line in enumerate(lines, start=1)
               if line.lstrip().startswith("#")}
    if name.endswith(".py"):
        skipped |= _docstring_lines(lines)
    return skipped


class ConfigScanner(BaseScanner):
    name = ScannerName.custom

    def scan(self, project_path: Path) -> list:
        deadline = Deadline(self.timeout_seconds)
        findings: list = []
        root = str(project_path)

        for rel_path, full_path, _filename in walk_project(
            root,
            deadline,
            max_files=MAX_FILES,
            max_path_chars=MAX_PATH_CHARS,
            accept=_is_config_like,
        ):
            text = read_text(full_path, MAX_FILE_BYTES)
            if text is None:
                continue
            findings.extend(self._scan_text(rel_path, text, deadline))
            if len(findings) >= MAX_FINDINGS:
                return findings[:MAX_FINDINGS]
        return findings

    def _scan_text(self, rel_path: str, text: str, deadline: Deadline) -> list:
        findings: list = []
        lines = text.splitlines()
        inactive = _inactive_lines(rel_path, lines)
        for line_number, line in enumerate(lines, start=1):
            if line_number % DEADLINE_CHECK_EVERY == 0:
                deadline.check()
            if (line_number in inactive or len(line) > MAX_LINE_CHARS
                    or not line.strip()):
                continue
            for rule in _match_line(line):
                findings.append(
                    Finding(
                        id=make_finding_id(
                            self.name, rule.rule_id, rel_path, line_number
                        ),
                        scanner=self.name,
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        file_path=rel_path,
                        line_number=line_number,
                        evidence=_make_evidence(line),
                    )
                )
        return findings
