"""End-to-end: ZIP upload -> ingest -> scan -> assess -> remediate -> rescan.

All five scanners run for real except the advisory lookup of pip-audit, and
the LLM is replaced, so the tests need no network and no API key.
"""
import io
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend.agent import planner
from backend.agent.llm import PatchSuggestion
from backend.compliance.mapper import ComplianceMapper
from backend.config import get_settings
from backend.scanners import dependencies
from backend.utils import paths
from scripts import self_audit

FIXTURES = Path(__file__).parent / "fixtures"
SECRETS = ("super_secret_key_12345", "admin123", "root_password_123")

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in
            ("bandit", os.environ.get("SEMGREP_BIN", "semgrep"))),
    reason="Bandit and Semgrep must be installed",
)


def fake_pip_audit(cmd, **kwargs):
    manifest = Path(cmd[cmd.index("-r") + 1]).read_text(encoding="utf-8")
    vulns = [{"id": "PYSEC-TEST-1", "fix_versions": ["3.0.0"], "aliases": []}]
    found = [{"name": "flask", "version": "2.0.0", "vulns": vulns}]
    payload = {"dependencies": found if "flask==2.0.0" in manifest else []}
    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload),
                                       stderr="")


@pytest.fixture(autouse=True)
def offline_advisories(monkeypatch):
    monkeypatch.setattr(dependencies, "subprocess", SimpleNamespace(
        run=fake_pip_audit, TimeoutExpired=subprocess.TimeoutExpired))


@pytest.fixture
def client(tmp_path, monkeypatch):
    values = {
        "DASHBOARD_ORIGIN": "http://localhost:8501", "MAX_UPLOAD_MB": "5",
        "SCANNER_TIMEOUT_SECONDS": "300", "RUNS_DIR": str(tmp_path / "runs"),
        "LLM_API_KEY": "test-key-not-real", "API_AUTH_TOKEN": "",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(paths, "UPLOAD_DIR", None)
    monkeypatch.setattr(paths, "WORKCOPIES_DIR", None)
    get_settings.cache_clear()
    from backend.main import create_app

    with TestClient(create_app()) as test_client:
        yield test_client
    get_settings.cache_clear()


def analyse(client, fixture: str) -> dict:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        for path in sorted((FIXTURES / fixture).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                zf.write(path, path.relative_to(FIXTURES / fixture).as_posix())
    response = client.post("/api/v1/runs", files={
        "file": (f"{fixture}.zip", archive.getvalue(), "application/zip")})
    assert response.status_code == 201, response.text
    run = response.json()
    assert not run["errors"], run["errors"]
    return run


def statuses(run: dict) -> dict:
    return {c["control_id"]: c["status"]
            for c in run["compliance_report"]["control_results"]}


def assert_no_secrets_anywhere(client, run_id: str) -> None:
    for fmt in ("json", "markdown"):
        text = client.get(f"/api/v1/runs/{run_id}/report?format={fmt}").text
        assert not [s for s in SECRETS if s in text], fmt
    runs_dir = Path(get_settings().runs_dir)
    stored = [p for p in runs_dir.rglob("*") if p.is_file()
              and not {"sandboxes", "workcopies"} & set(p.parts)]
    assert {"audit.log", f"{run_id}.json"} <= {p.name for p in stored}
    for path in stored:
        text = path.read_text(encoding="utf-8")
        assert not [s for s in SECRETS if s in text], path.name


def test_vulnerable_app_analysis_remediation_and_rescan(client, monkeypatch):
    run = analyse(client, "vulnerable_app")
    assert {f["scanner"] for f in run["findings"]} == {
        "custom", "bandit", "semgrep", "pip-audit"}
    before = statuses(run)
    for control_id in ("AC-01", "CR-01", "IV-01", "IV-02", "IV-03", "CM-01",
                       "SC-01", "SM-01"):
        assert before[f"PISF-{control_id}"] == "fail", control_id
    run_id = run["run_id"]
    assert_no_secrets_anywhere(client, run_id)

    original = paths.get_sandbox(run_id) / "app.py"
    original_bytes = original.read_bytes()
    old = '    app.run(host="0.0.0.0", port=5000, debug=True)'
    new = '    app.run(host="127.0.0.1", port=5000, debug=False)'
    monkeypatch.setattr(
        planner, "request_patch_suggestion",
        lambda **kwargs: PatchSuggestion(
            summary="Bind to loopback, debug off", file_path=kwargs["file_path"],
            original_snippet=old, replacement_snippet=new))

    base = f"/api/v1/runs/{run_id}"
    proposals = client.post(f"{base}/remediate",
                            json={"control_ids": ["PISF-SC-02"]}).json()["proposals"]
    assert len(proposals) == 1
    approved = client.post(f"{base}/patches/{proposals[0]['patch_id']}/approve")
    assert approved.json()["patch"]["status"] == "applied"
    rescan = client.post(f"{base}/rescan").json()

    assert original.read_bytes() == original_bytes
    assert new in (paths.get_workcopy(run_id) / "app.py").read_text("utf-8")
    assert rescan["comparison"]["resolved"]
    assert not rescan["comparison"]["introduced"]
    assert rescan["score_delta"] > 0
    assert statuses(client.get(base).json())["PISF-SC-02"] == "pass"
    assert_no_secrets_anywhere(client, run_id)


def test_secure_app_passes_every_automated_control(client):
    results = statuses(analyse(client, "secure_app"))
    methods = {c.id: c.assessment_method for c in ComplianceMapper().controls}
    for control_id, status in results.items():
        expected = "pass" if methods[control_id] == "automated" else "manual_review"
        assert status == expected, control_id


def test_compl_ai_passes_its_own_audit(monkeypatch, tmp_path):
    monkeypatch.setenv("RUNS_DIR", str(tmp_path / "runs"))
    get_settings.cache_clear()
    try:
        assert self_audit.main() == 0
    finally:
        get_settings.cache_clear()
