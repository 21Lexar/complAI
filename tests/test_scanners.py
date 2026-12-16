"""Scanner tests. Run from the project root with:  python -m pytest

Fake secrets are assembled from pieces so this file never contains a real-looking
secret literal (GitHub push protection and our own scanner would flag it).
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from backend.api.schemas import Severity
from backend.scanners import dependencies as dependencies_module
from backend.scanners import secrets as secrets_module
from backend.scanners.base import run_scanner
from backend.scanners.config_checks import ConfigScanner
from backend.scanners.dependencies import DependencyScanner
from backend.scanners.secrets import SecretsScanner

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
PASSWORD = "Sup3r" + "S3cretPw!"
PRIVATE_KEY_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"
HIGH_ENTROPY = "aZ3kQ9xT2mW8vB5nL7pR1cD4fG6hJ0sY"


def write(root, relative, content):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def scan(root, timeout=30):
    return SecretsScanner(timeout_seconds=timeout).scan(root)


def rule_ids(findings):
    return {f.rule_id for f in findings}


# ------------------------------------------------------------ detection
def test_detects_aws_key(tmp_path):
    write(tmp_path, "app/settings.py", f'AWS_ID = "{AWS_KEY}"\n')
    findings = scan(tmp_path)
    assert "SECRET-AWS-KEY" in rule_ids(findings)
    hit = next(f for f in findings if f.rule_id == "SECRET-AWS-KEY")
    assert hit.severity == Severity.critical
    assert hit.file_path == "app/settings.py"
    assert hit.line_number == 1


def test_detects_github_token(tmp_path):
    write(tmp_path, "ci.py", f'token_value = "{GITHUB_TOKEN}"\n')
    assert "SECRET-GITHUB-TOKEN" in rule_ids(scan(tmp_path))


def test_detects_private_key_header(tmp_path):
    write(tmp_path, "keys/id_rsa", f"{PRIVATE_KEY_HEADER}\nMIIEabc\n")
    assert "SECRET-PRIVATE-KEY" in rule_ids(scan(tmp_path))


@pytest.mark.parametrize("line", [
    f'password = "{PASSWORD}"',
    f"DB_PASSWORD = '{PASSWORD}'",
    f'config = {{"password": "{PASSWORD}"}}',
    f'password: str = "{PASSWORD}"',
    f'api_key="{PASSWORD}"',
])
def test_detects_hardcoded_credentials(tmp_path, line):
    write(tmp_path, "settings.py", line + "\n")
    assert "SECRET-HARDCODED-CREDENTIAL" in rule_ids(scan(tmp_path))


def test_detects_unquoted_value_in_env_file(tmp_path):
    write(tmp_path, ".env", f"DB_PASSWORD={PASSWORD}\n")
    assert "SECRET-ENV-CREDENTIAL" in rule_ids(scan(tmp_path))


def test_unquoted_pattern_not_used_in_code_files(tmp_path):
    write(tmp_path, "main.py", "password = get_password_from_vault()\n")
    assert scan(tmp_path) == []


def test_detects_high_entropy_literal(tmp_path):
    write(tmp_path, "util.py", f'blob = "{HIGH_ENTROPY}"\n')
    assert "SECRET-HIGH-ENTROPY" in rule_ids(scan(tmp_path))


def test_entropy_ignores_hashes_and_identifiers(tmp_path):
    write(tmp_path, "a.py", 'sha = "' + "a3f5" * 16 + '"\n'            # hex hash
                            'name = "ThisIsAVeryLongConstantNameForSomething"\n')
    assert scan(tmp_path) == []


# --------------------------------------------------------- false alarms
@pytest.mark.parametrize("line", [
    "LLM_API_KEY=your-api-key-here",
    "DB_PASSWORD=changeme-please",
    "SECRET_KEY=<put-secret-here>",
    "TOKEN=${TOKEN_FROM_CI}",
])
def test_placeholders_in_env_example_are_ignored(tmp_path, line):
    write(tmp_path, ".env.example", line + "\n")
    assert scan(tmp_path) == []


def test_template_variables_are_not_secrets(tmp_path):
    write(tmp_path, "t.py", 'line = f\'password = "{SOME_PASSWORD_VAR}"\'\n')
    assert scan(tmp_path) == []


def test_clean_project_has_no_findings(tmp_path):
    write(tmp_path, "main.py", "import os\nKEY = os.environ['API_KEY']\nprint('hi')\n")
    write(tmp_path, "README.md", "# Demo\nSet the password in your environment.\n")
    assert scan(tmp_path) == []


# --------------------------------------------------------------- masking
@pytest.mark.parametrize("filename,line,secret", [
    ("a.py", f'AWS = "{AWS_KEY}"', AWS_KEY),
    ("b.py", f'tok = "{GITHUB_TOKEN}"', GITHUB_TOKEN),
    ("c.py", f'password = "{PASSWORD}"', PASSWORD),
    (".env", f"DB_PASSWORD={PASSWORD}", PASSWORD),
    ("d.py", f'blob = "{HIGH_ENTROPY}"', HIGH_ENTROPY),
    ("e.py", f'a = "{AWS_KEY}"; password = "{PASSWORD}"', PASSWORD),
])
def test_secret_values_never_appear_in_findings(tmp_path, filename, line, secret):
    write(tmp_path, filename, line + "\n")
    findings = scan(tmp_path)
    assert findings
    for finding in findings:
        assert secret not in finding.evidence
        assert secret not in finding.model_dump_json()
        assert "[REDACTED]" in finding.evidence


def test_two_secrets_of_same_rule_on_one_line_are_both_masked(tmp_path):
    other = "An0ther" + "S3cretPw!"
    write(tmp_path, "x.py", f'password = "{PASSWORD}"; token = "{other}"\n')
    for finding in scan(tmp_path):
        assert PASSWORD not in finding.evidence
        assert other not in finding.evidence


# ------------------------------------------------ untrusted-input safety
ADVERSARIAL_LINES = [
    "password" + "=" * 1990,
    "password" + " " * 1990 + "=",
    "password" + "'" * 1990,
    "token:" + "a" * 1990,
    "secret = '" + "a" * 1980,
    "A" * 1990,
    "eyJ" + "a" * 1990,
    "AKIA" + "A" * 1990,
    "x_" * 995,
    ("password:" + " " * 3) * 400,
    '"' * 1990,
    "a=" * 995,
]


@pytest.mark.parametrize("filename", ["adversarial.py", ".env"])
def test_adversarial_lines_run_fast(tmp_path, filename):
    write(tmp_path, filename, "\n".join(ADVERSARIAL_LINES) + "\n")
    started = time.monotonic()
    scan(tmp_path, timeout=30)
    assert time.monotonic() - started < 5


def test_very_long_lines_are_skipped_quickly(tmp_path):
    write(tmp_path, "min.py", 'password = "' + "a" * 500_000 + '"\n')
    started = time.monotonic()
    assert scan(tmp_path) == []
    assert time.monotonic() - started < 2


def test_timeout_becomes_scanner_error(tmp_path):
    write(tmp_path, "a.py", "x = 1\n")
    result = run_scanner(SecretsScanner(timeout_seconds=-1), tmp_path)
    assert result.findings == []
    assert result.errors and "timed out" in result.errors[0].message


def test_too_many_files_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets_module, "MAX_FILES", 2)
    for i in range(3):
        write(tmp_path, f"f{i}.py", "x = 1\n")
    result = run_scanner(SecretsScanner(timeout_seconds=30), tmp_path)
    assert result.errors and "too many files" in result.errors[0].message


def test_oversize_files_are_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets_module, "MAX_FILE_BYTES", 100)
    write(tmp_path, "big.py", f'password = "{PASSWORD}"\n' + "# pad\n" * 100)
    assert scan(tmp_path) == []


def test_binary_files_are_skipped(tmp_path):
    (tmp_path / "bin.dat").write_bytes(b"\x00\x01\x02" + f'password = "{PASSWORD}"'.encode())
    assert scan(tmp_path) == []


def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    project = tmp_path / "project"
    project.mkdir()
    write(outside, "secret.py", f'password = "{PASSWORD}"\n')
    try:
        os.symlink(outside / "secret.py", project / "link.py")
        os.symlink(outside, project / "linkdir", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks on this system")
    assert scan(project) == []


def test_skips_vendor_directories(tmp_path):
    write(tmp_path, "node_modules/pkg/index.js", f'password = "{PASSWORD}"\n')
    write(tmp_path, ".git/config", f'password = "{PASSWORD}"\n')
    assert scan(tmp_path) == []


def test_overlong_path_does_not_crash_the_scan(tmp_path):
    deep = tmp_path
    for _ in range(6):
        deep = deep / ("d" * 100)
    try:
        write(deep, "x.py", f'password = "{PASSWORD}"\n')
    except OSError:  # Windows without long-path support cannot create it
        pytest.skip("filesystem cannot create a path this long")
    write(tmp_path, "ok.py", f'password = "{PASSWORD}"\n')
    result = run_scanner(SecretsScanner(timeout_seconds=30), tmp_path)
    assert not result.errors
    assert [f.file_path for f in result.findings] == ["ok.py"]


# ------------------------------------------------------------- contract
def test_findings_follow_the_contract(tmp_path):
    write(tmp_path, "pkg/a.py", f'password = "{PASSWORD}"\n')
    finding = scan(tmp_path)[0]
    assert finding.scanner.value == "custom"
    assert finding.file_path == "pkg/a.py"          # relative, forward slashes
    assert finding.line_number == 1
    assert not hasattr(finding, "control_id") and not hasattr(finding, "status")


def test_finding_ids_are_stable_across_scans(tmp_path):
    write(tmp_path, "a.py", f'password = "{PASSWORD}"\n')
    first = [f.id for f in scan(tmp_path)]
    second = [f.id for f in scan(tmp_path)]
    assert first == second and first


def test_results_are_deterministic_and_sorted(tmp_path):
    for name in ("b.py", "a.py", "c/z.py"):
        write(tmp_path, name, f'password = "{PASSWORD}"\n')
    paths = [f.file_path for f in scan(tmp_path)]
    assert paths == ["a.py", "b.py", "c/z.py"]
    assert paths == [f.file_path for f in scan(tmp_path)]


# ============================================== configuration weaknesses
def scan_config(root, timeout=30):
    return ConfigScanner(timeout_seconds=timeout).scan(root)


def config_rule_ids(findings):
    return {f.rule_id for f in findings}


# ------------------------------------------------------------- detection
def test_config_detects_debug_true(tmp_path):
    write(tmp_path, "settings.py", "DEBUG = True\n")
    findings = scan_config(tmp_path)
    hit = next(f for f in findings if f.rule_id == "CONFIG-DEBUG-MODE")
    assert hit.severity == Severity.high
    assert hit.line_number == 1
    assert hit.evidence == "DEBUG = True"


@pytest.mark.parametrize("filename,line", [
    ("settings.py", "DEBUG = True"),
    ("app.py", "app.run(port=8000, debug=True)"),
    (".env", "FLASK_DEBUG=1"),
    ("docker-compose.yml", "debug: true"),
    ("settings.py", "DEBUG_MODE = \"enabled\""),
])
def test_config_debug_form_variants(tmp_path, filename, line):
    write(tmp_path, filename, line + "\n")
    assert "CONFIG-DEBUG-MODE" in config_rule_ids(scan_config(tmp_path))


def test_config_debug_off_not_flagged(tmp_path):
    write(tmp_path, "settings.py", "DEBUG = False\ndebug=False\n")
    write(tmp_path, ".env", "FLASK_DEBUG=0\n")
    assert scan_config(tmp_path) == []


def test_config_debug_word_only_flagged(tmp_path):
    write(tmp_path, "settings.py", "IS_DEBUGGING_NOW = \"true\"\n")
    assert scan_config(tmp_path) == []


@pytest.mark.parametrize("filename,line", [
    ("settings.py", 'allow_origins=["*"]'),
    ("settings.py", 'allow_origin_regex=".*"'),
    ("app.py", 'CORS(app, origins="*")'),
    ("cors.conf", "Access-Control-Allow-Origin: *"),
    ("config.yml", "allowed_origins: '*'"),
])
def test_config_detects_wildcard_cors(tmp_path, filename, line):
    write(tmp_path, filename, line + "\n")
    assert "CONFIG-OPEN-CORS" in config_rule_ids(scan_config(tmp_path))


def test_config_specific_origin_not_flagged(tmp_path):
    write(tmp_path, "settings.py", 'allow_origins=["http://localhost:3000"]\n')
    assert scan_config(tmp_path) == []


@pytest.mark.parametrize("filename,line", [
    (".env", "DB_PASSWORD=admin"),
    ("config.py", 'password = "password1"'),
    (".env", "SECRET=123456"),
    (".env", "TOKEN=toor"),
    (".env", "api_key=ADMIN123"),
])
def test_config_detects_default_credentials(tmp_path, filename, line):
    write(tmp_path, filename, line + "\n")
    assert "CONFIG-DEFAULT-CREDENTIAL" in config_rule_ids(scan_config(tmp_path))


def test_config_strong_and_placeholder_values_not_flagged(tmp_path):
    write(tmp_path, "settings.py", 'password = "Tr0ub4dor&3xK!"\n')
    write(tmp_path, ".env", "\n".join([
        "DB_PASSWORD=${DB_PASSWORD}",
        "ADMIN_PASSWORD=<set-me>",
        "SECRET={{ placeholder }}",
        "DB_PASSWORD=changeme-please",
        "TOKEN=${TOKEN_FROM_CI}",
    ]) + "\n")
    assert scan_config(tmp_path) == []


@pytest.mark.parametrize("filename,line", [
    ("settings.py", "SESSION_COOKIE_SECURE = False"),
    ("settings.py", "SECURE_SSL_REDIRECT = False"),
    ("settings.py", "SECURE_HSTS_SECONDS = 0"),
    ("app.properties", "ssl_enabled=false"),
])
def test_config_detects_disabled_tls_settings(tmp_path, filename, line):
    write(tmp_path, filename, line + "\n")
    assert "CONFIG-INSECURE-TLS-SETTING" in config_rule_ids(scan_config(tmp_path))


def test_config_tls_values_that_are_fine(tmp_path):
    write(tmp_path, "settings.py", "\n".join([
        "SESSION_COOKIE_SECURE = True",
        "SECURE_HSTS_SECONDS = 31536000",
        "ssl_verify = full",
    ]) + "\n")
    assert scan_config(tmp_path) == []


@pytest.mark.parametrize("filename,line,secret", [
    (".env", "DB_PASSWORD=admin123", "admin123"),
    ("config.json", '{"password": "password1"}', "password1"),
    ("settings.yaml", "api_key: ADMIN123", "ADMIN123"),
    ("settings.py", 'db_url = "http://bob:hunter2@db.prod.net/x"', "hunter2"),
])
def test_config_evidence_masks_credential_values(tmp_path, filename, line, secret):
    write(tmp_path, filename, line + "\n")
    findings = scan_config(tmp_path)
    assert findings, "expected a config finding"
    for finding in findings:
        assert secret not in finding.evidence
        assert "[REDACTED]" in finding.evidence


def test_config_evidence_keeps_non_secret_lines_readable(tmp_path):
    write(tmp_path, "settings.py", "DEBUG = True\n")
    assert scan_config(tmp_path)[0].evidence == "DEBUG = True"


def test_config_detects_plain_http_endpoint(tmp_path):
    write(tmp_path, "settings.py",
          'gateway_url = "http://registry.internal/v2"\n')
    hit = next(f for f in scan_config(tmp_path)
               if f.rule_id == "CONFIG-PLAIN-ENDPOINT")
    assert hit.severity == Severity.medium


def test_config_local_and_https_endpoints_not_flagged(tmp_path):
    write(tmp_path, "settings.py", "\n".join([
        'backend = "https://api.example.org"',
        'gateway_url = "http://localhost:8000"',
        'db_url = "http://127.0.0.1:5432/admin"',
    ]) + "\n")
    assert scan_config(tmp_path) == []


def test_config_ignores_non_config_files(tmp_path):
    write(tmp_path, "lib.py", 'DEBUG = True\nallow_origins=["*"]\n')
    assert scan_config(tmp_path) == []


# --------------------------------------------------------------- contract
def test_config_findings_follow_the_contract(tmp_path):
    write(tmp_path, "pkg/settings.py", "DEBUG = True\n")
    finding = scan_config(tmp_path)[0]
    assert finding.scanner.value == "custom"
    assert finding.file_path == "pkg/settings.py"
    assert finding.rule_id.startswith("CONFIG-")
    assert not hasattr(finding, "control_id") and not hasattr(finding, "status")


def test_config_ids_stable_and_sorted(tmp_path):
    for name in ("b.env", "a/settings.py"):
        write(tmp_path, name, "DEBUG = True\n")
    first = [(f.file_path, f.id) for f in scan_config(tmp_path)]
    second = [(f.file_path, f.id) for f in scan_config(tmp_path)]
# os.walk visit order (root files before subdirs) is deterministic and stable
    first_len = len(first)
    assert first == second and first_len == 2
    assert [p for p, _ in first] == ["b.env", "a/settings.py"]


# ------------------------------------------------ untrusted-input safety
def test_config_adversarial_lines_run_fast(tmp_path):
    write(tmp_path, "settings.py", "\n".join(ADVERSARIAL_LINES) + "\n")
    started = time.monotonic()
    scan_config(tmp_path, timeout=30)
    assert time.monotonic() - started < 5


def test_config_timeout_becomes_scanner_error(tmp_path):
    write(tmp_path, "settings.py", "x = 1\n")
    result = run_scanner(ConfigScanner(timeout_seconds=-1), tmp_path)
    assert result.findings == []
    assert result.errors and "timed out" in result.errors[0].message


def test_config_too_many_files_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.scanners.config_checks.MAX_FILES", 2)
    for i in range(3):
        write(tmp_path, f"settings{i}.py", "x = 1\n")
    result = run_scanner(ConfigScanner(timeout_seconds=30), tmp_path)
    assert result.errors and "too many files" in result.errors[0].message


# -------------------------------------------------------- self-audit guard
# The tool must pass its own checks: our config files carry no secrets and
# our own settings are not insecure (SSD week 12 requirement).
REPO_ROOT = Path(__file__).resolve().parent.parent


def test_our_config_files_pass_our_own_scanners(tmp_path):
    for rel in (".env.example", "backend/config.py"):
        src = REPO_ROOT / rel
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    assert scan_config(tmp_path) == []
    assert scan(tmp_path) == []


def test_our_backend_source_is_clean():
    backend_dir = REPO_ROOT / "backend"
    assert scan(backend_dir) == []
    assert scan_config(backend_dir) == []


# =========================================== dependency vulnerabilities
def pip_audit_json(dependencies):
    return json.dumps({"dependencies": dependencies, "fixes": []})


def dep(name, version, vulns):
    return {"name": name, "version": version, "vulns": vulns}


def vuln(vuln_id, fixes=(), aliases=(), description="advisory"):
    return {"id": vuln_id, "fix_versions": list(fixes),
            "aliases": list(aliases), "description": description}


def fake_pip_audit(stdout, returncode=0):
    calls = []

    def run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr="")

    run.calls = calls
    return run


def fake_pip_audit_by_manifest(payloads, returncode=1):
    """Answer each call from the manifest temp file it was handed."""
    calls = []

    def run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        manifest = Path(cmd[cmd.index("-r") + 1])
        package = manifest.read_text(encoding="utf-8").strip().split("==")[0]
        return subprocess.CompletedProcess(
            cmd, returncode, stdout=payloads[package], stderr="")

    run.calls = calls
    return run


def scan_deps(root, timeout=30):
    return DependencyScanner(timeout_seconds=timeout).scan(root)


def patch_pip_audit(monkeypatch, fake):
    monkeypatch.setattr(dependencies_module.subprocess, "run", fake)


def test_dependencies_detects_vulnerable_package(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt", "requests==2.19.1\n")
    payload = pip_audit_json([dep("requests", "2.19.1", [
        vuln("PYSEC-2026-2275", ["2.33.0"], ["CVE-2026-25645", "GHSA-gc5v"])])])
    patch_pip_audit(monkeypatch, fake_pip_audit(payload, returncode=1))

    findings = scan_deps(tmp_path)
    assert len(findings) == 1
    hit = findings[0]
    assert hit.rule_id == "PYSEC-2026-2275"
    assert hit.scanner.value == "pip-audit"
    assert hit.severity == Severity.medium  # a fixed version exists
    assert hit.file_path == "requirements.txt"
    assert hit.line_number is None           # dependency findings have no line
    assert "requests==2.19.1" in hit.evidence
    assert "CVE-2026-25645" in hit.evidence


def test_dependencies_missing_fix_is_high(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt", "abandoned==1.0.0\n")
    payload = pip_audit_json([dep("abandoned", "1.0.0", [vuln("PYSEC-2020-1")])])
    patch_pip_audit(monkeypatch, fake_pip_audit(payload, returncode=1))
    assert scan_deps(tmp_path)[0].severity == Severity.high


def test_dependencies_clean_project_has_no_findings(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt", "requests==2.33.0\n")
    payload = pip_audit_json([dep("requests", "2.33.0", [])])
    patch_pip_audit(monkeypatch, fake_pip_audit(payload, returncode=0))
    assert scan_deps(tmp_path) == []


def test_dependencies_dedupes_repeated_advisories(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt", "requests==2.19.1\n")
    repeated = vuln("PYSEC-1", ["2.0"], description="a")
    payload = pip_audit_json([dep("requests", "2.19.1",
                                  [repeated, vuln("PYSEC-1", ["2.0"], description="b")])])
    patch_pip_audit(monkeypatch, fake_pip_audit(payload, returncode=1))
    assert len(scan_deps(tmp_path)) == 1


# ------------------------------------------------ subprocess safety rules
def test_dependencies_uses_argument_list_never_shell(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt", "requests==2.33.0\n")
    fake = fake_pip_audit(pip_audit_json([dep("requests", "2.33.0", [])]))
    patch_pip_audit(monkeypatch, fake)
    scan_deps(tmp_path)

    cmd, kwargs = fake.calls[0]
    manifest = cmd[cmd.index("-r") + 1]
    assert isinstance(cmd, list)
    assert cmd[:3] == [sys.executable, "-m", "pip_audit"]
    assert "--no-deps" in cmd and "--disable-pip" in cmd and "--format" in cmd
    assert not kwargs.get("shell")           # never shell=True
    assert kwargs.get("timeout") and kwargs.get("cwd")
    # the uploaded path is never handed to the subprocess
    assert str(tmp_path) not in manifest
    assert Path(manifest).name == "requirements.txt"


def test_dependencies_bad_audit_output_becomes_scanner_error(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt", "requests==2.33.0\n")
    patch_pip_audit(monkeypatch, fake_pip_audit("", returncode=1))
    result = run_scanner(DependencyScanner(timeout_seconds=30), tmp_path)
    assert result.findings == []
    assert result.errors
    assert result.errors[0].message == "Dependency audit could not be completed"
    assert "Traceback" not in result.errors[0].message


def test_dependencies_timeout_becomes_scanner_error(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt", "requests==2.33.0\n")

    def boom(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 30)

    patch_pip_audit(monkeypatch, boom)
    result = run_scanner(DependencyScanner(timeout_seconds=30), tmp_path)
    assert result.findings == []
    assert result.errors and "timed out" in result.errors[0].message


def test_dependencies_without_manifest_is_empty(tmp_path):
    write(tmp_path, "app.py", "print('hi')\n")
    write(tmp_path, "deps.txt", "requests==2.19.1\n")  # not a requirements file
    assert scan_deps(tmp_path) == []


def test_dependencies_ignores_vendor_directories(tmp_path, monkeypatch):
    write(tmp_path, "node_modules/pkg/requirements.txt", "requests==2.19.1\n")
    fake = fake_pip_audit("")
    patch_pip_audit(monkeypatch, fake)
    assert scan_deps(tmp_path) == []
    assert fake.calls == []  # subprocess never ran


def test_dependencies_findings_stable_and_sorted(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt", "flask==0.12\n")
    write(tmp_path, "a/requirements.txt", "requests==2.19.1\n")
    fake = fake_pip_audit_by_manifest({
        "flask": pip_audit_json([dep("flask", "0.12", [vuln("PYSEC-F", ["1.0"])])]),
        "requests": pip_audit_json([dep("requests", "2.19.1", [vuln("PYSEC-R", ["2.0"])])]),
    })
    patch_pip_audit(monkeypatch, fake)
    first = [(f.file_path, f.id) for f in scan_deps(tmp_path)]
    second = [(f.file_path, f.id) for f in scan_deps(tmp_path)]
    assert first == second and len(first) == 2
    assert [p for p, _ in first] == ["a/requirements.txt", "requirements.txt"]

def test_dependencies_reports_unpinned_and_audits_only_clean_pins(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt",
          "--index-url https://user:pw@evil.example/simple\n"
          "requests==2.33.0  # pinned\n"
          "flask>=2.0\n"
          "django==4.*\n"
          "pyyaml==6.0.2 \\\n    --hash=sha256:abc\n"
          "git+https://someone:s3cretpass@example.org/r.git\n")
    captured = []

    def run(cmd, **kwargs):
        captured.append(Path(cmd[cmd.index("-r") + 1]).read_text("utf-8"))
        return subprocess.CompletedProcess(
            cmd, 0, stdout=pip_audit_json([]), stderr="")

    patch_pip_audit(monkeypatch, run)
    findings = scan_deps(tmp_path)
    assert [f.line_number for f in findings] == [3, 4, 7]
    assert {f.rule_id for f in findings} == {"DEP-UNPINNED"}
    assert "s3cretpass" not in " ".join(f.evidence for f in findings)
    assert captured == ["requests==2.33.0\npyyaml==6.0.2\n"]


@pytest.mark.parametrize("line", [
    'SECRET_KEY = "q8Zr2LmN5pTaXv"', "secret-key: 'q8Zr2LmN5pTaXv'"])
def test_secret_key_assignments_are_detected_and_masked(tmp_path, line):
    write(tmp_path, "settings.py", line + "\n")
    findings = scan(tmp_path)
    assert findings and all("q8Zr2LmN5pTaXv" not in f.evidence for f in findings)


@pytest.mark.parametrize("folder", ["frontend", "backend"])
def test_our_own_sources_are_clean(folder):
    assert scan(REPO_ROOT / folder) == []
    assert scan_config(REPO_ROOT / folder) == []


def test_our_requirements_are_exactly_pinned():
    text = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert dependencies_module._split_requirements(text)[1] == []


def test_config_ignores_comments_and_docstrings_but_not_code(tmp_path):
    write(tmp_path, "settings.py",
          '''"""Notes:
    DEBUG = True
"""
# DEBUG = True
"""x"""; DEBUG = True
DEBUG = True
''')
    write(tmp_path, ".env", "# FLASK_DEBUG=1\n")
    hits = [f.line_number for f in scan_config(tmp_path)
            if f.rule_id == "CONFIG-DEBUG-MODE"]
    assert hits == [5, 6]


def test_comparison_treats_a_moved_finding_as_unchanged():
    from backend.api.schemas import Finding
    from backend.storage.runs import compare_findings

    def finding(identifier, line, evidence="eval(x)"):
        return Finding(id=identifier, scanner="bandit", rule_id="B307", title="t",
                       severity="medium", file_path="a.py", line_number=line,
                       evidence=evidence)

    result = compare_findings(
        [finding("old", 3), finding("gone", 9, "eval(y)")],
        [finding("new", 4), finding("fresh", 12, "eval(z)")])
    assert result.unchanged == ["new"]
    assert result.resolved == ["gone"]
    assert result.introduced == ["fresh"]
    numbered = compare_findings(
        [finding("a", 30, "29 import os\n30 import subprocess\n")],
        [finding("b", 29, "28 x = 1\n29 import subprocess\n")])
    assert numbered.unchanged == ["b"] and not numbered.introduced
