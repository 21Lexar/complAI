# Compl-AI (SecureCoder)

Checks a Python project against Pakistan's PISF 2026 framework, proposes fixes with an LLM, and applies them to a working copy after you approve each one.

Upload a ZIP, get findings from five scanners (secrets, configuration, dependencies, Bandit, Semgrep) mapped to PISF controls, review patches, rescan and export the report. The uploaded original is never modified or executed.

## Requirements

- Python 3.10 or later (tested with 3.14)
- Node.js and npm (to build the web UI)
- Network access for the dependency audit and, if used, the LLM

## Setup

Linux and macOS:

```bash
python -m venv .venv
source .venv/bin/activate          # fish: source .venv/bin/activate.fish
pip install -r requirements.txt    # includes bandit and pip-audit

python -m venv .venv-semgrep       # Semgrep gets its own environment
.venv-semgrep/bin/pip install -r requirements-semgrep.txt

cp .env.example .env               # then edit, see below
cd frontend && npm ci && npm run build && cd ..
```

On Windows use `.venv\\Scripts\\activate`, `.venv-semgrep\\Scripts\\pip` and `copy`.

In `.env`, set `SEMGREP_BIN` to the **absolute** path of `.venv-semgrep/bin/semgrep`.

## Run

With the virtual environment active:

```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000/. The API serves the built UI. Keep it bound to `127.0.0.1`.

Alternatives, each with the API running:

- UI development server: `cd frontend && npm run dev` (http://localhost:8501)
- Serve the built UI separately: `python app.py --open`
- Desktop-style window (Chrome, Chromium or Edge): `python app.py --desktop`

## Configuration (`.env`)

| Variable | Required | Meaning |
|---|---|---|
| `DASHBOARD_ORIGIN` | yes | the one allowed CORS origin |
| `MAX_UPLOAD_MB` | yes | upload limit, 1-200 |
| `SCANNER_TIMEOUT_SECONDS` | yes | timeout per scanner, 1-600 |
| `RUNS_DIR` | yes | where runs, reports, sandboxes and the audit log are stored |
| `DEBUG` | no | default `false` |
| `SEMGREP_BIN` | no | default `semgrep` |
| `API_AUTH_TOKEN` | no | require a bearer token on the API (16+ characters) |
| `LLM_API_KEY` | no | needed only for patch proposals |
| `LLM_PROVIDER`, `LLM_MODEL`, `LLM_BASE_URL`, `LLM_TIMEOUT_SECONDS` | no | see [agent and UI guide](docs/agent-and-ui.md) |

With an LLM configured, masked code excerpts from the uploaded project are sent to that provider. Masking is pattern-based and can miss unusual secrets.

## Tests

```bash
pytest tests/ -v                   # set SEMGREP_BIN if semgrep is not on PATH
python scripts/self_audit.py       # Compl-AI's scanners on its own code
```

Tests that need Bandit or Semgrep are skipped if the tool is not found.

## Layout

```
backend/     API, scanners, compliance engine, ingestion, storage, agent
frontend/    React web UI
semgrep_rules/  local Semgrep rules
scripts/     self-audit
tests/       unit, API and end-to-end tests with fixtures
app.py       static UI server
```

## Documentation

- [API and security controls](docs/api-and-security.md)
- [Ingestion and SAST](docs/ingestion-and-sast.md)
- [Compliance framework](docs/compliance-framework.md)
- [Remediation agent and UI](docs/agent-and-ui.md)
- [Self-compliance checklist](docs/self-compliance-checklist.md)
- [Final test report](docs/final-test-report.md)

## Limits

Local, single-user tool. No user accounts, and stored data is not encrypted. A passing automated control means the scanners found nothing, not that the project is certified. See the [checklist](docs/self-compliance-checklist.md) for open gaps.
