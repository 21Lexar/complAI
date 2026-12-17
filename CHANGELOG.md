# CHANGELOG — compl-ai-final build

## 2026-12-17 — Integration and self-compliance

### Added
- Unified ingestion (`ingest_project`), storage under `RUNS_DIR`, new Semgrep rules.
- Optional `API_AUTH_TOKEN`, structured `audit.log`, per-run artifacts, remediation scope.
- `DEP-UNPINNED` findings for unpinned requirements.
- LLM remediation agent (propose, approve, apply to a working copy, rescan).
- React web UI in `frontend/`.
- End-to-end tests, `scripts/self_audit.py`, `docs/self-compliance-checklist.md`.

### Changed
- `DELETE /runs/{id}` returns 200 with a body instead of 204.
- Dependencies pinned exactly; Semgrep moved to `requirements-semgrep.txt`.
- `app.py` serves the React UI instead of being a Streamlit stub.

### Fixed
- Uploaded scanner config and ignore files can no longer suppress findings.
- Archive symlinks and colliding names are rejected.
- `SECRET_KEY = "..."` is detected and masked.

Runs stored under the old `uploads/` layout are not migrated.

### Fixed after live testing
See `docs/final-test-report.md`.

## Files changed (vs source member folders)

### backend/api/schemas.py — MERGED (Member 1 + Member 3)
- Member 3's Finding, ScannerError, ScanResult kept verbatim (authoritative)
- Added `info = "info"` to Severity enum
- Added ControlStatus, ScannerExecutionStatus enums (from Member 1)
- Added compliance models (Control, ExcludedControl, MaskedEvidence, ControlResult, ComplianceSummary, ComplianceReport) from Member 1, adapted to use Severity/ScannerName types
- Removed Member 1's SeverityLevel (uppercase) in favour of Member 3's Severity (lowercase)
- MaskedEvidence.scanner changed from str to ScannerName

### backend/scanners/sast.py — MODIFIED (Member 2)
- Added BanditScanner(BaseScanner) and SemgrepScanner(BaseScanner) wrapper classes
- _normalise_bandit/_normalise_semgrep now return list[Finding] instead of list[dict]
- Severity mapping changed from uppercase strings to Severity enum values
- line_number 0 → None (Finding model requires ge=1 or None)
- Finding IDs now use make_finding_id from base.py (pipe separator, sha256[:16])
- _deterministic_id kept as backward-compatible wrapper for tests
- Old ScannerError plain class removed; uses Pydantic ScannerError from schemas
- Old SASTResult class removed; run_sast() returns ScanResult
- Added MAX_FINDINGS = 1_000 cap
- Added --disable-version-check to Semgrep command (SR-10)
- Added B311, B605, B607 to BANDIT_RULE_IDS
- Evidence truncated after masking to respect Finding.evidence max_length=500

### backend/compliance/mapper.py — MODIFIED (Member 1)
- `finding.scanner.lower()` → `finding.scanner.value` (ScannerName is already lowercase)
- Imports use merged schemas types

### backend/compliance/engine.py — MODIFIED (Member 1)
- SeverityLevel → Severity throughout
- Removed unused MaskedEvidence import
- Fail-safe fix: when scanner_statuses is None AND control requires scanners → MANUAL_REVIEW (was silent PASS)
- scanner_statuses values normalized via .value for ScannerExecutionStatus enum

### backend/compliance/report.py — MODIFIED (Member 1)
- SeverityLevel → Severity, MaskedEvidence.scanner uses ScannerName
- Hex masking regex kept at {32,64} per team decision
- Removed unused json import

### backend/compliance/controls.json — MODIFIED (Member 1)
- `secrets:*` rules → `custom:SECRET-*` (matches Member 3's SecretsScanner rule IDs)
- `config:*` rules → `custom:CONFIG-*` (matches Member 3's ConfigScanner rule IDs)
- Phantom Semgrep rules replaced with actual local rule IDs from python_security.yaml
- Added bandit:B324 to PISF-CR-01
- PISF-CR-02: assessment_method set to "manual" (no Semgrep CSPRNG rule yet)
- PISF-LG-01: removed non-existent semgrep:python.logging.sensitive-data-leak
- PISF-CM-01: added semgrep debug-true rules for Django and Flask
- PISF-CM-02: removed non-existent semgrep:python.cors.wildcard-origin

### backend/api/routes.py — MODIFIED (Member 3)
- Fixed import: `extract_archive` → `receive_and_extract` (Member 2's actual function name)
- _extract_project now returns Path (receive_and_extract creates its own sandbox)
- Added BanditScanner, SemgrepScanner to SCANNER_CLASSES (was 3 scanners, now 5)
- Added sandbox cleanup after scanning (shutil.rmtree in finally block)
- Added shutil import

### tests/test_compliance.py — MODIFIED (Member 1)
- `SeverityLevel.HIGH` → `Severity.high`, etc. throughout
- `scanner="bandit"` → `scanner=ScannerName.bandit`, etc.
- `scanner="unknown_scanner"` → `scanner=ScannerName.custom` (valid enum)
- `scanner="secrets"` → `scanner=ScannerName.custom` (matches SecretsScanner)
- `rule_id="secrets:generic-api-key"` → `rule_id="SECRET-HARDCODED-CREDENTIAL"` (actual rule ID)
- Finding IDs padded to 16 chars (min_length=1 constraint)
- Added test_engine_fail_safe_when_no_scanner_statuses (verifies fail-safe default)
- Added scanner_statuses to engine.evaluate calls where pass/fail is tested
- Removed base_dir from report test (file_path already relative)
- Added ScannerName import

### tests/test_sast.py — MODIFIED (Member 2)
- Dict access `f["rule_id"]` → attribute access `f.rule_id` throughout
- `f["severity"] in ("HIGH", "CRITICAL")` → `f.severity in (Severity.high, Severity.critical)`
- `_validate_finding_format` rewritten for Finding objects (isinstance check, enum check)
- Removed REQUIRED_FINDING_KEYS and VALID_SEVERITIES dicts
- Added imports: Finding, ScannerName, Severity from schemas
- `findings[0]["scanner"] == "bandit"` → `findings[0].scanner == ScannerName.bandit`

### Files copied unchanged
- backend/scanners/base.py, _fs.py, secrets.py, dependencies.py, config_checks.py
- backend/utils/security.py, paths.py
- backend/ingestion/upload.py, file_filter.py, project_map.py
- backend/config.py, main.py
- backend/storage/runs.py
- tests/test_scanners.py
- semgrep_rules/python_security.yaml
- All test fixtures (vulnerable_app/, secure_app/)

### New files
- All __init__.py (9 files)
- backend/agent/planner.py, llm.py, patch.py (stubs)
- app.py (Streamlit stub)
- tests/test_remediation.py, test_end_to_end.py (stubs)
- .env.example, .gitignore, requirements.txt, README.md
- sample_projects/README.md
- CHANGELOG.md (this file)

## Verification results

### pytest
- **114 passed, 1 failed, 1 skipped** (84s)
- Failed: test_overlong_path_does_not_crash_the_scan — Windows 260-char path limit prevents test setup (OS limitation, not a code bug)
- Skipped: test_pip_audit_finds_known_vuln — pip-audit not in venv PATH

### Bandit self-scan
- 0 HIGH, 1 MEDIUM (false positive: "0.0.0.0" string in blocked list), 6 LOW
- All LOW findings are expected: subprocess import (required), B105 false positive on enum value "pass", B603 on intentionally shell=False calls

### Bandit rule verification
- B311 (random): confirmed in Bandit 1.9.4
- B605 (start_process_with_a_shell): documented in Bandit 1.9.4
- B607 (start_process_with_partial_path): confirmed in Bandit 1.9.4

### pip-audit
- Not run in venv (requires separate install due to Python 3.14 compatibility)
- Available globally for manual verification

### FastAPI startup
- App boots successfully with all 3 routes: /api/v1/projects, /api/v1/scans, /health
- CORS restricted to single dashboard origin
- Debug mode off by default
- Generic error handler returns "Internal server error" (no stack traces)

### Security checks confirmed
- Upload size limit enforced via chunked read before full body materializes
- CORS restricted to DASHBOARD_ORIGIN (never "*")
- Debug off by default (config.py fails closed)
- No stack traces in error responses (generic error handler in main.py)
- Temp archive cleanup in routes.py finally block
- Semgrep runs with --metrics off, --disable-version-check, local rules only
- Path traversal tests pass (test_scanners.py)
- Secret masking tests pass (test_compliance.py, test_scanners.py)
- Optional[int] for line_number enforced (Finding model ge=1, sast.py converts 0→None)
- RunStore stores masked evidence via ReportGenerator
- Engine gets real scanner statuses (routes.py derives from ScanResult)

## Remaining items for the team

1. **test_overlong_path_does_not_crash_the_scan** — Needs Windows long-path support enabled (registry: LongPathsEnabled=1) or test adjusted for Windows path limits
2. **pip-audit in venv** — Requires Python 3.9–3.13 compatible environment; use global install for now
3. **semgrep in venv** — Same Python version constraint; global semgrep 1.181.0 works
4. **Member 4 stubs** — agent/planner.py, agent/llm.py, agent/patch.py, app.py need implementation
5. **End-to-end tests** — test_end_to_end.py is a stub
6. **RunStore integration in scan endpoint** — Basic wiring in place; full run lifecycle (create record, store results, track patches) needs team coordination
