"""Run Compl-AI's own scanners and PISF engine over Compl-AI's shipped code.

    python scripts/self_audit.py

Exit code 0 only if every automated control passes and nothing high or
critical is left unmapped. Test code and tests/fixtures (deliberately
vulnerable) are not shipped and are not audited. Frontend npm packages are
audited separately with `npm audit` in frontend/.
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SHIPPED = (
    "app.py", "backend", "scripts", "semgrep_rules",
    "requirements.txt", "requirements-semgrep.txt", ".env.example",
    "frontend/src", "frontend/index.html", "frontend/package.json",
    "frontend/tsconfig.json", "frontend/vite.config.ts",
)
# Needed to construct settings when there is no .env; an existing value wins.
DEFAULTS = {
    "DASHBOARD_ORIGIN": "http://localhost:8501",
    "MAX_UPLOAD_MB": "25",
    "SCANNER_TIMEOUT_SECONDS": "300",
    "RUNS_DIR": "./runs",
}


def copy_shipped(target: Path) -> None:
    for name in SHIPPED:
        source, destination = ROOT / name, target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            shutil.copytree(source, destination,
                            ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy2(source, destination)


def main() -> int:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
    for key, value in DEFAULTS.items():
        os.environ.setdefault(key, value)

    from backend.api.routes import _scan, engine_scanner_statuses
    from backend.compliance.engine import ComplianceEngine
    from backend.compliance.mapper import ComplianceMapper
    from backend.config import get_settings

    with tempfile.TemporaryDirectory(prefix="complai-self-") as work:
        copy_shipped(Path(work))
        scan, statuses = _scan(Path(work), get_settings().scanner_timeout_seconds)

    mapper = ComplianceMapper()
    mapping = mapper.map_findings(scan.findings)
    results = ComplianceEngine(mapper.controls).evaluate(
        mapping, engine_scanner_statuses(statuses))
    automated = {c.id for c in mapper.controls
                 if c.assessment_method == "automated"}

    for item in statuses:
        print(f"scanner {item.scanner_id}: {item.status.value}, "
              f"{item.finding_count} finding(s) {item.message or ''}".rstrip())
    for result in results:
        print(f"{result.control_id}: {result.status.value}")
    for finding in mapping.unmapped_findings:
        print(f"unmapped {finding.severity.value} {finding.rule_id} "
              f"{finding.file_path}:{finding.line_number}")

    not_passed = [r.control_id for r in results
                  if r.control_id in automated and r.status.value != "pass"]
    serious = [f for f in mapping.unmapped_findings
               if f.severity.value in ("high", "critical")]
    if not_passed or serious:
        print(f"SELF-AUDIT FAILED: {', '.join(not_passed) or 'unmapped findings'}")
        return 1
    print(f"SELF-AUDIT PASSED: all {len(automated)} automated controls pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
