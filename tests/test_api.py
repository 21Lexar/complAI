"""API integration tests (Developer 3): run lifecycle, limits, error handling.

Each test gets an isolated RUNS_DIR / UPLOAD_DIR / WORKCOPIES_DIR under
tmp_path. The scanner set is replaced by the two fast custom scanners plus
a deliberately failing "bandit", so the tests do not depend on Bandit,
Semgrep or pip-audit being installed and still exercise the fail-closed
scanner-status path. The agent (Developer 4) is faked where needed.
"""
import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.api import routes
from backend.api.schemas import (
    PatchProposal,
    ScannerExecutionStatus,
    ScannerName,
    ScannerRunStatus,
)
from backend.compliance.mapper import CompliancePolicyError
from backend.config import get_settings
from backend.scanners.base import BaseScanner, ScannerFailure
from backend.scanners.config_checks import ConfigScanner
from backend.scanners.secrets import SecretsScanner
from backend.storage.runs import RunRecord
from backend.utils import paths

FIXTURES = Path(__file__).parent / "fixtures"
VULNERABLE_APP = FIXTURES / "vulnerable_app"
# Raw credential values planted in the vulnerable fixture: none of them may
# ever appear in an API response or a report.
PLANTED_SECRETS = ("super_secret_key_12345", "admin123", "root_password_123")
VALID_LOOKING_ID = "0" * 32


class MissingBandit(BaseScanner):
    name = ScannerName.bandit

    def scan(self, project_path):
        raise ScannerFailure("Bandit is not installed or not on PATH.")


TEST_SCANNERS = (
    ("secrets", SecretsScanner),
    ("config", ConfigScanner),
    ("bandit", MissingBandit),
)


# ──────────────────────────────────────────────────────────────── helpers
def zip_dir(directory: Path) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(directory.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                zf.write(path, path.relative_to(directory).as_posix())
    return buffer.getvalue()


def zip_files(files: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buffer.getvalue()


def upload(client, data: bytes, name="project.zip", url="/api/v1/runs"):
    return client.post(url, files={"file": (name, data, "application/zip")})


def assert_no_planted_secrets(text: str):
    for secret in PLANTED_SECRETS:
        assert secret not in text, f"raw secret leaked: {secret}"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DASHBOARD_ORIGIN", "http://localhost:8501")
    monkeypatch.setenv("MAX_UPLOAD_MB", "1")
    monkeypatch.setenv("SCANNER_TIMEOUT_SECONDS", "60")
    monkeypatch.setenv("RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.delenv("DEBUG", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    get_settings.cache_clear()
    monkeypatch.setattr(paths, "UPLOAD_DIR", tmp_path / "uploads")
    monkeypatch.setattr(paths, "WORKCOPIES_DIR", tmp_path / "workcopies")
    monkeypatch.setattr(routes, "SCANNERS", TEST_SCANNERS)

    from backend.main import create_app

    with TestClient(create_app(), raise_server_exceptions=False) as test_client:
        yield test_client
    get_settings.cache_clear()


@pytest.fixture
def vulnerable_run(client):
    response = upload(client, zip_dir(VULNERABLE_APP), "vulnerable_app.zip")
    assert response.status_code == 201, response.text
    return response.json()


def control(report: dict, control_id: str) -> dict:
    return next(c for c in report["control_results"]
                if c["control_id"] == control_id)


# ─────────────────────────────────────────────────────── full run creation
def test_create_run_runs_full_pipeline(vulnerable_run):
    run = vulnerable_run
    assert len(run["run_id"]) == 32
    assert run["project_name"] == "vulnerable_app.zip"
    assert run["status"] == "scanned"
    assert run["finding_count"] == len(run["findings"]) > 0
    rule_ids = {f["rule_id"] for f in run["findings"]}
    assert "CONFIG-DEBUG-MODE" in rule_ids
    assert any(r.startswith("SECRET-") for r in rule_ids)

    tree = run["project_tree"]
    assert tree["type"] == "directory" and tree["stats"]["total_files"] >= 3
    assert {c["name"] for c in tree["children"]} >= {"app.py", "settings.py"}

    summary = run["compliance_summary"]
    assert summary["failed"] > 0
    assert run["baseline_compliance_summary"] == summary
    assert run["comparison"]["resolved"] == []
    assert run["comparison"]["introduced"] == []


def test_scanner_statuses_are_real_and_failures_fail_closed(client, vulnerable_run):
    statuses = {s["scanner_id"]: s for s in vulnerable_run["scanner_statuses"]}
    assert statuses["secrets"]["status"] == "completed"
    assert statuses["config"]["status"] == "completed"
    assert statuses["bandit"]["status"] == "failed"
    assert "not installed" in statuses["bandit"]["message"]

    report = client.get(f"/api/v1/runs/{vulnerable_run['run_id']}/report").json()
    # PISF-SC-02 is proven only by bandit:B104; bandit failed -> never PASS.
    assert control(report, "PISF-SC-02")["status"] == "manual_review"
    # Debug mode was found by the config scanner -> FAIL regardless.
    assert control(report, "PISF-CM-01")["status"] == "fail"


def test_engine_status_aggregation_fails_closed():
    def status(scanner_id, name, state):
        return ScannerRunStatus(scanner_id=scanner_id, scanner=name, status=state)

    done, failed = ScannerExecutionStatus.COMPLETED, ScannerExecutionStatus.FAILED
    aggregated = routes.engine_scanner_statuses([
        status("secrets", ScannerName.custom, done),
        status("config", ScannerName.custom, failed),
        status("semgrep", ScannerName.semgrep, done),
    ])
    assert aggregated == {"custom": failed, "semgrep": done}
    # order must not matter
    aggregated = routes.engine_scanner_statuses([
        status("config", ScannerName.custom, failed),
        status("secrets", ScannerName.custom, done),
    ])
    assert aggregated == {"custom": failed}


def test_responses_and_reports_never_contain_raw_secrets(client, vulnerable_run):
    run_id = vulnerable_run["run_id"]
    assert_no_planted_secrets(json.dumps(vulnerable_run))
    assert_no_planted_secrets(client.get(f"/api/v1/runs/{run_id}").text)
    assert_no_planted_secrets(client.get(f"/api/v1/runs/{run_id}/report").text)
    assert_no_planted_secrets(
        client.get(f"/api/v1/runs/{run_id}/report?format=markdown").text)
    stored = (Path(get_settings().runs_dir) / f"{run_id}.json").read_text("utf-8")
    assert_no_planted_secrets(stored)


class LeakyBandit(BaseScanner):
    """Mimics real Bandit B105 output: the password is in the title, and a
    short value survives sast.py's own evidence masking."""
    name = ScannerName.bandit

    def scan(self, project_path):
        from backend.api.schemas import Finding, Severity
        from backend.scanners.base import make_finding_id
        return [Finding(
            id=make_finding_id(self.name, "B105", "app.py", 37),
            scanner=self.name, rule_id="B105",
            title="Possible hardcoded password: 'admin123'",
            severity=Severity.low, file_path="app.py", line_number=37,
            evidence='37 DATABASE_PASSWORD = "admin123"\n38 x = 1\n',
        )]


def test_secrets_in_scanner_titles_are_masked_before_storage(client, monkeypatch):
    monkeypatch.setattr(routes, "SCANNERS", (("bandit", LeakyBandit),))
    response = upload(client, zip_files({"app.py": "x = 1\n"}))
    assert response.status_code == 201
    run_id = response.json()["run_id"]
    finding = response.json()["findings"][0]
    assert finding["title"] == "Possible hardcoded password: '[REDACTED_VALUE]'"
    assert finding["id"] == LeakyBandit(1).scan(None)[0].id  # id unchanged

    stored = (Path(get_settings().runs_dir) / f"{run_id}.json").read_text("utf-8")
    for text in (response.text, stored,
                 client.get(f"/api/v1/runs/{run_id}").text,
                 client.get(f"/api/v1/runs/{run_id}/report").text,
                 client.get(f"/api/v1/runs/{run_id}/report?format=markdown").text):
        assert "admin123" not in text


def test_list_and_get_runs(client, vulnerable_run):
    listed = client.get("/api/v1/runs")
    assert listed.status_code == 200
    assert [r["run_id"] for r in listed.json()] == [vulnerable_run["run_id"]]
    assert "findings" not in listed.json()[0]  # summary only

    detail = client.get(f"/api/v1/runs/{vulnerable_run['run_id']}")
    assert detail.status_code == 200
    assert detail.json()["findings"] == vulnerable_run["findings"]

    assert client.get("/api/v1/runs?limit=0").status_code == 422
    assert client.get("/api/v1/runs?limit=501").status_code == 422


# ──────────────────────────────────────────────────────────── report export
def test_report_export_json_and_markdown(client, vulnerable_run):
    run_id = vulnerable_run["run_id"]
    as_json = client.get(f"/api/v1/runs/{run_id}/report?format=json")
    assert as_json.status_code == 200
    report = as_json.json()
    assert report["run_id"] == run_id
    assert report["summary"] == vulnerable_run["compliance_summary"]
    assert report["excluded_controls"]
    assert {s["scanner_id"] for s in report["metadata"]["scanner_statuses"]} == {
        "secrets", "config", "bandit"}

    as_md = client.get(f"/api/v1/runs/{run_id}/report?format=markdown")
    assert as_md.status_code == 200
    assert as_md.headers["content-type"].startswith("text/markdown")
    assert f'complai-report-{run_id}.md' in as_md.headers["content-disposition"]
    assert as_md.text.startswith("# Compl-AI Compliance Assessment Report")

    assert client.get(f"/api/v1/runs/{run_id}/report?format=html").status_code == 422


# ─────────────────────────────────────────────── run id / path traversal
@pytest.mark.parametrize("bad_id", [
    "not-a-run",
    "..",
    "..%2F..%2Fetc%2Fpasswd",
    "%2e%2e",
    "A" * 32,            # uppercase: not the canonical id format
    "0" * 31,
    "0" * 33,
    VALID_LOOKING_ID,    # well-formed but unknown
])
def test_bad_or_unknown_run_ids_are_404(client, bad_id):
    for method, suffix in (("get", ""), ("get", "/report"),
                           ("post", "/rescan"), ("post", "/remediate"),
                           ("delete", "")):
        response = getattr(client, method)(f"/api/v1/runs/{bad_id}{suffix}")
        assert response.status_code == 404, (method, suffix, response.text)


# ───────────────────────────────────────────────────────── upload limits
def test_upload_over_limit_is_rejected_before_endpoint(client):
    big = b"PK\x03\x04" + b"\0" * (2 * 1024 * 1024)
    response = upload(client, big)
    assert response.status_code == 413
    assert client.get("/api/v1/runs").json() == []  # no run was created


def test_chunked_upload_without_content_length_is_capped(client):
    def body():
        yield b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.zip\"\r\n\r\n"
        for _ in range(3):
            yield b"\0" * (1024 * 1024)
        yield b"\r\n--b--\r\n"

    response = client.post(
        "/api/v1/runs", content=body(),
        headers={"content-type": "multipart/form-data; boundary=b"})
    assert response.status_code == 413
    assert client.get("/api/v1/runs").json() == []


def test_middleware_rejects_before_the_endpoint_runs(client, monkeypatch):
    calls = []
    monkeypatch.setattr(routes, "_read_upload", lambda f: calls.append(1))

    def chunked():
        for _ in range(3):
            yield b"\0" * (1024 * 1024)

    declared = upload(client, b"PK\x03\x04" + b"\0" * (3 * 1024 * 1024))
    streamed = client.post("/api/v1/runs", content=chunked(),
                           headers={"content-type": "multipart/form-data; boundary=b"})
    assert declared.status_code == streamed.status_code == 413
    assert declared.json() == {"detail": "Request body exceeds the size limit"}
    assert calls == []


def test_file_just_over_limit_is_rejected_by_endpoint(client):
    # Fits under the middleware's multipart allowance, but the file itself
    # is over MAX_UPLOAD_MB: the endpoint's own check must catch it.
    data = b"PK\x03\x04" + b"\0" * (1024 * 1024)
    assert upload(client, data).status_code == 413


@pytest.mark.parametrize("data,expected", [
    (b"", 400),
    (b"plain text, not a zip", 415),
    (b"%PDF-1.7 fake", 415),
])
def test_empty_and_non_zip_uploads(client, data, expected):
    assert upload(client, data).status_code == expected
    assert client.get("/api/v1/runs").json() == []


def test_corrupt_zip_is_rejected_and_run_marked_failed(client):
    response = upload(client, b"PK\x03\x04" + b"garbage" * 50)
    assert response.status_code == 422
    assert response.json() == {"detail": routes.ARCHIVE_REJECTED}
    runs = client.get("/api/v1/runs").json()
    assert [r["status"] for r in runs] == ["failed"]
    assert not any(paths.UPLOAD_DIR.glob(f"{runs[0]['run_id']}*"))


def test_zip_with_path_traversal_entry_is_rejected(client, tmp_path):
    data = zip_files({"ok.py": "x = 1\n", "../escape.py": "x = 2\n"})
    response = upload(client, data)
    assert response.status_code == 422
    assert not (tmp_path / "escape.py").exists()
    assert not (paths.UPLOAD_DIR.parent / "escape.py").exists()


def test_client_filename_is_display_only(client):
    data = zip_files({"settings.py": "DEBUG = True\n"})
    response = upload(client, data, name="..\\..\\evil name.zip")
    assert response.status_code == 201
    assert response.json()["project_name"] == "evil name.zip"
    # control characters are stripped (httpx would percent-encode them, so
    # check the helper directly)
    assert routes._safe_name("../a\x07b\x1b.zip") == "ab.zip"
    assert routes._safe_name("") == "upload.zip"


# ───────────────────────────────────────────────────────── error handling
def test_broken_policy_fails_closed_with_503(client, monkeypatch):
    def broken_mapper(*args, **kwargs):
        raise CompliancePolicyError("bad catalogue")

    monkeypatch.setattr(routes, "ComplianceMapper", broken_mapper)
    response = upload(client, zip_files({"settings.py": "DEBUG = True\n"}))
    assert response.status_code == 503
    assert response.json() == {"detail": routes.POLICY_UNAVAILABLE}
    assert [r["status"] for r in client.get("/api/v1/runs").json()] == ["failed"]


def test_unexpected_error_returns_generic_500_without_details(client, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("secret internal detail C:\\host\\path")

    monkeypatch.setattr(routes, "_assess", explode)
    response = upload(client, zip_files({"settings.py": "DEBUG = True\n"}))
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    assert "internal detail" not in response.text


def test_concurrent_operation_on_same_run_is_409(client, vulnerable_run):
    run_id = vulnerable_run["run_id"]
    with routes._run_lock(run_id):
        assert client.post(f"/api/v1/runs/{run_id}/rescan").status_code == 409
        assert client.delete(f"/api/v1/runs/{run_id}").status_code == 409
    assert client.post(f"/api/v1/runs/{run_id}/rescan").status_code == 200


def test_delete_is_allowed_by_cors(client):
    response = client.options(
        "/api/v1/runs/" + VALID_LOOKING_ID,
        headers={"Origin": "http://localhost:8501",
                 "Access-Control-Request-Method": "DELETE"})
    assert response.status_code == 200
    assert "DELETE" in response.headers["access-control-allow-methods"]


# ───────────────────────────────────────────────────── remediation flow
def test_remediation_unavailable_until_agent_exists(client, vulnerable_run):
    run_id = vulnerable_run["run_id"]
    response = client.post(f"/api/v1/runs/{run_id}/remediate")
    assert response.status_code == 503
    assert response.json() == {"detail": routes.REMEDIATION_UNAVAILABLE}


@pytest.fixture
def debug_run(client):
    data = zip_files({"settings.py": "DEBUG = True\nTIMEOUT = 30\n"})
    response = upload(client, data, "debug_app.zip")
    assert response.status_code == 201
    return response.json()


@pytest.fixture
def fake_agent(monkeypatch):
    calls = {"applied": []}

    def propose(record, workcopy):
        calls["workcopy"] = workcopy
        return [
            PatchProposal(
                patch_id="fix-debug", file_path="settings.py",
                rule_ids=["CONFIG-DEBUG-MODE"],
                summary="Turn DEBUG off",
                diff_preview='-DEBUG = True\n+DEBUG = False\n# token = "ghp_'
                             + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" + '"',
            ),
            {"patch_id": "escape", "file_path": "../outside.py"},
            {"patch_id": "abs", "file_path": "C:/Windows/win.ini"},
            {"patch_id": "bad id!", "file_path": "settings.py"},
            {"patch_id": "fix-debug", "file_path": "settings.py"},  # duplicate
            {"patch_id": "other", "file_path": "settings.py",
             "summary": "second option"},
        ]

    def apply(run_id, patch_id, workcopy):
        calls["applied"].append(patch_id)
        target = workcopy / "settings.py"
        target.write_text(target.read_text().replace("DEBUG = True",
                                                     "DEBUG = False"))

    monkeypatch.setattr(routes, "_agent_propose", propose)
    monkeypatch.setattr(routes, "_agent_apply", apply)
    return calls


def test_full_remediation_cycle(client, debug_run, fake_agent):
    run_id = debug_run["run_id"]
    debug_finding = next(f["id"] for f in debug_run["findings"]
                         if f["rule_id"] == "CONFIG-DEBUG-MODE")
    original = paths.UPLOAD_DIR / run_id / "settings.py"
    original_bytes = original.read_bytes()

    proposed = client.post(f"/api/v1/runs/{run_id}/remediate")
    assert proposed.status_code == 200, proposed.text
    proposals = proposed.json()["proposals"]
    # unsafe paths, malformed ids and duplicates are dropped
    assert [p["patch_id"] for p in proposals] == ["fix-debug", "other"]
    assert "ghp_" not in proposals[0]["diff_preview"]
    assert "+DEBUG = False" in proposals[0]["diff_preview"]
    assert fake_agent["workcopy"] == (paths.WORKCOPIES_DIR / run_id).resolve()

    # previews are never persisted; only metadata is
    stored = (Path(get_settings().runs_dir) / f"{run_id}.json").read_text("utf-8")
    assert "diff_preview" not in stored and "+DEBUG = False" not in stored

    approved = client.post(f"/api/v1/runs/{run_id}/patches/fix-debug/approve")
    assert approved.status_code == 200, approved.text
    body = approved.json()
    assert body["patch"]["status"] == "applied"
    assert body["patch"]["applied_at"]
    assert body["run_status"] == "patch_applied"

    # the original upload is untouched; only the working copy changed
    assert original.read_bytes() == original_bytes
    assert "DEBUG = False" in (paths.WORKCOPIES_DIR / run_id / "settings.py").read_text()

    rejected = client.post(f"/api/v1/runs/{run_id}/patches/other/reject")
    assert rejected.json()["patch"]["status"] == "rejected"
    assert client.post(
        f"/api/v1/runs/{run_id}/patches/other/approve").status_code == 409
    assert client.post(
        f"/api/v1/runs/{run_id}/patches/fix-debug/reject").status_code == 409
    assert client.post(
        f"/api/v1/runs/{run_id}/patches/missing/approve").status_code == 404

    rescan = client.post(f"/api/v1/runs/{run_id}/rescan")
    assert rescan.status_code == 200, rescan.text
    result = rescan.json()
    assert result["status"] == "rescanned"
    assert debug_finding in result["comparison"]["resolved"]
    assert result["comparison"]["introduced"] == []
    assert result["compliance_summary"]["failed"] < \
        result["baseline_compliance_summary"]["failed"]
    assert result["score_delta"] is None or result["score_delta"] >= 0

    report = client.get(f"/api/v1/runs/{run_id}/report").json()
    assert debug_finding in report["comparison_summary"]["resolved_finding_ids"]
    assert control(report, "PISF-CM-01")["status"] != "fail"

    detail = client.get(f"/api/v1/runs/{run_id}").json()
    assert [p["status"] for p in detail["patches"]] == ["applied", "rejected"]


def test_failed_patch_application_is_recorded(client, debug_run, fake_agent,
                                              monkeypatch):
    def broken_apply(run_id, patch_id, workcopy):
        raise ValueError("patched file no longer parses")

    run_id = debug_run["run_id"]
    client.post(f"/api/v1/runs/{run_id}/remediate")
    monkeypatch.setattr(routes, "_agent_apply", broken_apply)
    response = client.post(f"/api/v1/runs/{run_id}/patches/fix-debug/approve")
    assert response.status_code == 200
    assert response.json()["patch"]["status"] == "failed"
    assert response.json()["run_status"] == "scanned"


def test_second_remediate_keeps_applied_working_copy(client, debug_run, fake_agent):
    run_id = debug_run["run_id"]
    client.post(f"/api/v1/runs/{run_id}/remediate")
    client.post(f"/api/v1/runs/{run_id}/patches/fix-debug/approve")
    client.post(f"/api/v1/runs/{run_id}/remediate")  # all ids are duplicates now
    assert "DEBUG = False" in (paths.WORKCOPIES_DIR / run_id / "settings.py").read_text()


def test_rescan_without_patches_scans_original(client, debug_run):
    run_id = debug_run["run_id"]
    result = client.post(f"/api/v1/runs/{run_id}/rescan").json()
    assert result["status"] == "rescanned"
    assert result["comparison"]["resolved"] == []
    assert result["score_delta"] in (None, 0.0)


# ──────────────────────────────────────────────────────────────── delete
def test_delete_removes_record_files_and_reports(client, debug_run, fake_agent):
    run_id = debug_run["run_id"]
    client.post(f"/api/v1/runs/{run_id}/remediate")  # creates the work copy
    runs_dir = Path(get_settings().runs_dir)
    assert (paths.UPLOAD_DIR / run_id).is_dir()
    assert (paths.WORKCOPIES_DIR / run_id).is_dir()
    assert (runs_dir / "reports" / f"{run_id}.json").is_file()

    deleted = client.delete(f"/api/v1/runs/{run_id}")
    assert deleted.json() == {"run_id": run_id, "deleted": True}
    assert client.get(f"/api/v1/runs/{run_id}").status_code == 404
    assert not (paths.UPLOAD_DIR / run_id).exists()
    assert not (paths.WORKCOPIES_DIR / run_id).exists()
    assert not (runs_dir / "reports" / f"{run_id}.json").exists()
    assert not (runs_dir / "reports" / f"{run_id}.md").exists()
    assert paths.UPLOAD_DIR.is_dir() and paths.WORKCOPIES_DIR.is_dir()
    assert client.delete(f"/api/v1/runs/{run_id}").status_code == 404


# ────────────────────────────────────────────────── legacy + storage
def test_stateless_scan_endpoint_still_works(client):
    response = upload(client, zip_dir(VULNERABLE_APP), url="/api/v1/scans")
    assert response.status_code == 200
    body = response.json()
    assert body["findings"] and body["errors"]
    assert_no_planted_secrets(response.text)
    assert not any(paths.UPLOAD_DIR.iterdir())  # sandbox cleaned up


def test_old_run_files_without_new_fields_still_load():
    legacy = {
        "run_id": VALID_LOOKING_ID, "project_name": "p", "status": "scanned",
        "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        "findings": [], "errors": [], "patches": [],
        "baseline_findings": [], "comparison": None,
    }
    record = RunRecord.model_validate_json(json.dumps(legacy))
    assert record.scanner_statuses == [] and record.compliance_summary is None


# ─────────────────────────────────────────── token, audit log, scope, detail
API_TOKEN = "test-token-0123456789-abcdef"


@pytest.fixture
def token_client(client, monkeypatch):
    monkeypatch.setenv("API_AUTH_TOKEN", API_TOKEN)
    get_settings.cache_clear()
    from backend.main import create_app

    with TestClient(create_app(), raise_server_exceptions=False) as protected:
        yield protected


def audit_events():
    path = Path(get_settings().runs_dir) / "audit.log"
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()]


@pytest.mark.parametrize("header", [None, "Bearer wrong", API_TOKEN])
def test_api_token_is_required_when_configured(token_client, header):
    headers = {"Authorization": header} if header else {}
    response = token_client.get("/api/v1/runs", headers=headers)
    assert response.status_code == 401
    assert response.headers["x-content-type-options"] == "nosniff"
    assert audit_events()[-1]["event"] == "auth_failed"


def test_valid_token_health_and_preflight_pass(token_client):
    ok = token_client.get("/api/v1/runs",
                          headers={"Authorization": f"Bearer {API_TOKEN}"})
    assert ok.status_code == 200
    assert token_client.get("/health").status_code == 200
    preflight = token_client.options("/api/v1/runs", headers={
        "Origin": "http://localhost:8501",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "Authorization"})
    assert preflight.status_code == 200
    assert API_TOKEN not in repr(get_settings())


def test_short_api_token_stops_startup(client, monkeypatch):
    from backend.config import ConfigError

    monkeypatch.setenv("API_AUTH_TOKEN", "short")
    get_settings.cache_clear()
    with pytest.raises(ConfigError) as error:
        get_settings()
    assert "short" not in str(error.value)


def test_audit_log_records_lifecycle_without_secrets(client):
    name = 'x\n{"event":"forged"} password="hunter2hunter2".zip'
    run = upload(client, zip_dir(VULNERABLE_APP), name).json()
    upload(client, b"not a zip")
    client.delete(f"/api/v1/runs/{run['run_id']}")

    path = Path(get_settings().runs_dir) / "audit.log"
    text = path.read_text("utf-8")
    events = [e["event"] for e in audit_events()]
    assert events == ["run_created", "scan_completed", "upload_rejected",
                      "run_deleted"]
    assert "hunter2hunter2" not in text
    assert audit_events()[0]["run_id"] == run["run_id"]
    assert_no_planted_secrets(text)
    if path.stat().st_mode & 0o777 != 0o666:  # POSIX permissions
        assert path.stat().st_mode & 0o777 == 0o600


def test_run_detail_has_scores_report_and_artifacts(client, debug_run):
    assert debug_run["baseline_score"] == debug_run["current_score"]
    assert debug_run["compliance_report"]["control_results"]
    meta = Path(get_settings().runs_dir) / f"{debug_run['run_id']}_meta"
    assert sorted(p.name for p in meta.iterdir()) == [
        "baseline_report.json", "tree.json"]
    client.delete(f"/api/v1/runs/{debug_run['run_id']}")
    assert not meta.exists()


@pytest.mark.parametrize("run_id, name", [
    ("../etc", "tree.json"), (VALID_LOOKING_ID, "../x.json")])
def test_artifact_helpers_reject_unsafe_names(tmp_path, run_id, name):
    from backend.storage.runs import RunNotFound, RunStorageError, RunStore

    with pytest.raises((RunNotFound, RunStorageError)):
        RunStore(tmp_path).save_artifact(run_id, name, "{}")


def test_remediate_scope_limits_what_the_agent_sees(client, debug_run,
                                                    monkeypatch):
    seen = {}

    def propose(record, workcopy, **options):
        seen["ids"] = [f.id for f in record.findings]
        seen["options"] = options
        return []

    monkeypatch.setattr(routes, "_agent_propose", propose)
    url = f"/api/v1/runs/{debug_run['run_id']}/remediate"
    wanted = debug_run["findings"][0]["id"]

    assert client.post(url, json={"finding_ids": [wanted],
                                  "max_patches": 2}).status_code == 200
    assert seen == {"ids": [wanted], "options": {"max_patches": 2}}
    client.post(url, json={"control_ids": ["PISF-NOPE"]})
    assert seen["ids"] == []
    client.post(url)
    assert len(seen["ids"]) == len(debug_run["findings"])
    assert client.post(url, json={"max_patches": 999}).status_code == 422
    assert client.post(url, json={"extra": 1}).status_code == 422
