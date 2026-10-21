# Compl-AI (SecureCoder)

Agentic AI security tool that analyses Python projects against Pakistan's PISF 2026 framework.

## Quick Start

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
copy .env.example .env        # then edit values
uvicorn backend.main:app --reload
```

## Run Tests

```bash
pytest tests/ -v
```

## Project Structure

```
compl-ai-final/
  backend/
    api/          schemas.py, routes.py
    scanners/     base.py, sast.py, secrets.py, config_checks.py, dependencies.py
    compliance/   mapper.py, engine.py, report.py, controls.json
    ingestion/    upload.py
    utils/        security.py, paths.py, file_filter.py, project_map.py
    storage/      runs.py
    agent/        planner.py, llm.py, patch.py (stubs)
    config.py, main.py
  tests/
  semgrep_rules/  python_security.yaml (local pinned rules)
  app.py          Streamlit entry point (stub)
```
