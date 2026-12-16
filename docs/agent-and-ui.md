# Compl-AI Backend API & Security Controls

Owner: Developer 3 (API, config, custom scanners, run storage).
Code: [`backend/api/routes.py`](../backend/api/routes.py), [`backend/api/schemas.py`](../backend/api/schemas.py), [`backend/main.py`](../backend/main.py), [`backend/config.py`](../backend/config.py), [`backend/storage/runs.py`](../backend/storage/runs.py).
Tests: [`tests/test_api.py`](../tests/test_api.py).

Run the API with `uvicorn backend.main:app`. Interactive docs are at `/docs` while the server runs.

---

## 1. Run lifecycle

```
POST /runs ──► scanned ──► POST /remediate ──► proposals (patch: proposed)
                  │                               │
                  │            approve ──► applied (run: patch_applied)
                  │            reject  ──► rejected
                  ▼                               ▼
            POST /rescan  ◄───────────────────────┘
                  │
                  ▼
              rescanned  (before/after comparison + score delta)
```

A run that fails during ingestion, assessment or storage gets status `failed`. A failed run that was scanned once can still be rescanned.

What happens inside `POST /runs`:
1. The upload is size-checked and must start with ZIP magic bytes.
2. A `RunRecord` is created with a new 32-hex `run_id`.
3. **Ingestion (Dev 2):** safe extraction into `RUNS_DIR/sandboxes/<run_id>`, then `filter_project`, then `build_project_tree`.
4. **Scanning:** all 5 scanners run on the sandbox. Each gets a real `ScannerExecutionStatus`: `failed` if it reported an error, otherwise `completed`.
5. **Assessment (Dev 1):** `ComplianceMapper`, then `ComplianceEngine`, then `ReportGenerator`. The report is saved to `RUNS_DIR/reports/<run_id>.json|.md`.
6. Findings, errors, scanner statuses, project tree and compliance summary are saved to `RUNS_DIR/<run_id>.json`. The first scan's findings and summary become the **baseline**.

## 2. Endpoints

All paths are under `/api/v1`. Error bodies are always `{"detail": "<safe message>"}`.

| Method | Path | Success | Response model | Notes |
|---|---|---|---|---|
| POST | `/runs` | 201 | `RunDetailResponse` | multipart field `file` (ZIP) |
| GET | `/runs?limit=100` | 200 | `list[RunSummaryResponse]` | newest first, `1 ≤ limit ≤ 500` |
| GET | `/runs/{run_id}` | 200 | `RunDetailResponse` | findings are masked again on output |
| GET | `/runs/{run_id}/report?format=json` | 200 | `ComplianceReport` | stored, already-masked report |
| GET | `/runs/{run_id}/report?format=markdown` | 200 | `text/markdown` file | sent as an attachment, `complai-report-<run_id>.md` |
| POST | `/runs/{run_id}/remediate` | 200 | `RemediationResponse` | asks the agent for proposals; optional `RemediateRequest` body (`finding_ids`, `control_ids`, `max_patches` 1–50) |
| GET | `/runs/{run_id}/patches` | 200 | `RemediationResponse` | stored proposals with masked previews |
| POST | `/runs/{run_id}/patches/{patch_id}/approve` | 200 | `PatchDecisionResponse` | approves, then applies to the working copy |
| POST | `/runs/{run_id}/patches/{patch_id}/reject` | 200 | `PatchDecisionResponse` | |
| POST | `/runs/{run_id}/rescan` | 200 | `RescanResponse` | scans the working copy if one exists, otherwise the original |
| DELETE | `/runs/{run_id}` | 200 | `DeleteRunResponse` | removes the record, artifacts, sandbox, working copy and reports |
| POST | `/scans` | 200 | `ScanResult` | stateless: scan, return masked findings, keep nothing |
| POST | `/projects` | 201 | `UploadResponse` | stores the ZIP only (legacy) |
| GET | `/health` | 200 | `{"status": "ok"}` | |

### Status codes

| Code | When |
|---|---|
| 400 | Empty upload |
| 401 | `API_AUTH_TOKEN` is set and the bearer token is missing or wrong |
| 404 | Unknown run, patch or report, **and any malformed run id** (see §4) |
| 409 | Run is busy with another operation; run not scanned yet; patch already decided; run files deleted |
| 413 | Upload larger than `MAX_UPLOAD_MB` |
| 415 | Upload is not a ZIP |
| 422 | Archive rejected by ingestion (traversal, zip bomb, corrupt), or invalid query parameters |
| 500 | Storage failure, or an unexpected error (generic message, no stack trace) |
| 503 | Compliance policy unavailable, extraction unavailable, or the remediation agent is not implemented yet |

### Patch approval semantics
- A patch can only be approved or rejected while it is `proposed`. An `approved` patch can be approved again to retry applying it.
- If applying the patch raises an error, the patch is stored as `failed` and the response is still **200**. The UI should read `patch.status`.
- If the agent module is missing, the response is **503** and the patch stays `approved`, so it can be retried later.

## 3. Contracts with other developers

The API reaches the other modules through one lazily imported function each. Until a module exists, the call fails closed with 503.

| Seam in `routes.py` | Expected function | Owner |
|---|---|---|
| `_ingest_project` | `backend.ingestion.upload.ingest_project(archive_path, run_id) -> (sandbox_path, project_tree)` | Dev 2 |
| `_agent_propose` | `backend.agent.planner.propose_patches(record: RunRecord, workcopy: Path) -> list[PatchProposal]` | Dev 4 |
| `_agent_apply` | `backend.agent.patch.apply_patch(run_id: str, patch_id: str, workcopy: Path) -> None` (raises on failure) | Dev 4 |

- Until `ingest_project` exists, the API builds the same pipeline itself from `receive_and_extract`, `filter_project` and `build_project_tree`.
- The sandbox must be `RUNS_DIR/sandboxes/<run_id>` and the working copy `RUNS_DIR/workcopies/<run_id>`. The API derives both paths from the validated run id and never stores host paths.
- `PatchProposal` is defined in `schemas.py`: `patch_id` (`[A-Za-z0-9][A-Za-z0-9_-]{0,63}`), `file_path` (relative to the working copy), `rule_ids`, `summary`, `diff_preview`.
- The API **re-validates** every proposal. It drops a proposal if:
  - it doesn't fit the model;
  - its `patch_id` is a duplicate;
  - its path is absolute, has a drive letter, contains `..`, or resolves outside the working copy.
- The agent keeps the patch bodies itself, keyed by `patch_id`. RunStore stores only `PatchRecord` metadata.
- `diff_preview` is masked with `mask_sensitive_content()` and returned once. RunStore never writes it; the agent keeps its own masked copy under `RUNS_DIR/patches/` so the UI can show it again.

## 4. Security controls

| Control | Implementation |
|---|---|
| Upload size cap | `BodySizeLimitMiddleware` (`main.py`) rejects a declared `Content-Length` over the cap without reading the body. It also counts the bytes actually received, which matters for chunked bodies, and aborts with 413 **before the endpoint runs**. The endpoint then checks the file size again. Cap = `MAX_UPLOAD_MB` + 1 MiB allowance for the multipart framing. |
| File type | Only content starting with `PK\x03\x04` is accepted. The declared content type is ignored. |
| Client filename | Used only as a display name: base name only, control characters stripped, at most 100 chars. Never used to build a path. |
| Run id validation | `RunStore.path_for` accepts only `^[0-9a-f]{32}$` and checks that the resolved path stays inside `RUNS_DIR`. Every run endpoint loads the record first, so any crafted id (`..`, encoded traversal, wrong length or case) gives **404** before a path is built. |
| Path containment | Sandbox, working copy and report paths go through `verify_path_within_sandbox`. Deletes refuse to remove a storage root. |
| Original preserved (SR-7) | Remediation writes only to `RUNS_DIR/workcopies/<run_id>`. The copy is created once and never overwritten afterwards. |
| Fail closed | Each scanner class gets a real status. Statuses are combined per `ScannerName`, and if any class fails, that name counts as failed (`secrets` and `config` share `custom`). Controls whose scanner did not complete become `manual_review`, never `pass`. A broken `controls.json` gives 503 and marks the run `failed`. |
| Secret handling | The secrets scanner masks values. The config scanner masks credential values in quoted, unquoted and JSON/YAML forms, plus `user:pass@` in URLs. The API masks evidence again on output. Reports are masked by Dev 1's `mask_sensitive_content`. Scanner error messages have host paths replaced with `<project>` and are masked. |
| No stack traces | `main.py` sends unhandled errors to a generic `500 Internal server error`. Details are only logged on the server. |
| Event loop safety | Endpoints are plain `def`, so FastAPI runs them in a worker thread. A long scan does not block other requests. |
| Concurrency | A per-run lock makes a second operation on the same run fail with 409 instead of racing on its files. |
| Atomic storage | Run records and reports are written to a temp file, then `os.replace`, with `chmod 0600` where supported. |
| CORS | A single origin (`DASHBOARD_ORIGIN`, never `*`). Methods: `GET`, `POST`, `DELETE`. Headers: `Content-Type`, `Accept`, `Authorization`. No credentials. |
| API token (optional) | With `API_AUTH_TOKEN` set (16+ characters), every `/api/` request needs `Authorization: Bearer <token>`, compared with `hmac.compare_digest` before the body is read. `/health` and the UI files stay open. The web UI asks for the token and keeps it for the browser tab. |
| Audit log | See below. |
| Unpinned dependencies | `DEP-UNPINNED` (low) for any requirement without an exact `==` pin. Those are not audited, so both `PISF-SM-01` and `PISF-SM-02` fail. Upload options such as index URLs never reach pip-audit. |
| Debug | Off unless `DEBUG=true`. Invalid values stop startup. |

### Audit log (PISF-LG-01 / LG-02)

`RUNS_DIR/audit.log`, mode `0600`, one JSON object per line with `timestamp` and `event`. Events: `auth_failed`, `run_created`, `upload_rejected`, `scan_completed`, `scan_failed`, `patch_proposed`, `patch_approved`, `patch_rejected`, `patch_applied`, `patch_failed`, `rescan_completed`, `run_deleted`. Strings are URL-decoded, secret-masked and stripped of control and path characters; only a well-formed `run_id` is kept verbatim. The file is append-only from the application's side, not tamper-proof against someone with access to the host. It is not rotated, and a failed write is logged without failing the request.

### Per-run artifacts

`RunStore.save_artifact` writes `RUNS_DIR/<run_id>_meta/` atomically (`0600`), for fixed names only. The API stores `tree.json` and `baseline_report.json` (the "before" report, kept after rescans).

## 5. Configuration (`.env`)

Configuration fails closed: a missing or invalid required value stops startup, and error messages name the setting but never print its value.

| Variable | Required | Range / format | Purpose |
|---|---|---|---|
| `DASHBOARD_ORIGIN` | yes | `http(s)://host[:port]`, not `*` | the one CORS origin allowed |
| `MAX_UPLOAD_MB` | yes | 1–200 | upload cap (see the limitation in §6) |
| `SCANNER_TIMEOUT_SECONDS` | yes | 1–600 | timeout **per scanner** |
| `RUNS_DIR` | yes | path | run records (`<id>.json`), `reports/`, `uploads/` |
| `DEBUG` | no | `true/false/1/0/yes/no` | FastAPI debug mode, default off |
| `SEMGREP_BIN` | no | executable name/path | Semgrep binary (see `requirements-semgrep.txt`) |
| `API_AUTH_TOKEN` | no | 16+ printable ASCII | require a bearer token on `/api/` |
| `LLM_API_KEY` | no | string | read only by the agent through `require_llm_key()` |

## 6. Known limitations / open items

- **Semgrep dependencies:** Semgrep 1.189.0 (latest at the time of writing) pins `mcp==1.29.0` (CVE-2026-59951, -115563, -116684, -116685, -116686) and `wcmatch~=8.3` (CVE-2026-132276). Install it in its own environment (`requirements-semgrep.txt`). Compl-AI runs only `semgrep scan`, not its MCP server. `requirements.txt` audits clean.
- Without `API_AUTH_TOKEN` there is no authentication, and another web page open in the same browser can send a form upload to the local API. Set a token on shared machines.
- There is no rate limiting.
- A rejected upload still leaves a `failed` run in the history.
- `POST /projects` stores archives that no endpoint reads and nothing deletes. Prefer `POST /runs`.
- Scanning runs inside the request. With 5 scanners at 120 s each, `POST /runs` and `/rescan` can take minutes, so set client timeouts to match.
