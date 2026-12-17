# Compl-AI Self-Compliance Checklist (PISF 2026)

Audit date: 2026-12-17. Scope: shipped code (`backend/`, `app.py`, `scripts/`, `semgrep_rules/`, `frontend/`, requirement files, `.env.example`). Test code and the deliberately vulnerable `tests/fixtures/` are not shipped and are not audited.

Repeat with:

```bash
python scripts/self_audit.py
pip-audit -r requirements.txt
cd frontend && npm audit
```

## 1. Automated controls

All 13 pass: AC-01, AC-02, CR-01, SC-01, SC-02, CM-01, CM-02, CM-03, IV-01, IV-02, IV-03, IV-04, SM-01. `npm audit` and `pip-audit -r requirements.txt` report no known vulnerabilities.

Accepted findings (low, mapped to no control): Bandit B404/B603 in `app.py`, `scanners/dependencies.py` and `scanners/sast.py`. Each is a `subprocess` call with an argument list, no shell, and no user-controlled executable.

Two earlier false positives were removed by changing the code, because the scanners ignore `nosec`: B105 on the `ControlStatus` enum and B104 on an address string in `config_checks.py`.

**Exception:** Semgrep 1.189.0 pins `mcp==1.29.0` and `wcmatch~=8.3`, which have published advisories (see `api-and-security.md`, section 6). It is installed separately and is not in `requirements.txt`. A `pip-audit` of the Semgrep environment reports them.

## 2. Manual controls

A scanner cannot prove these. "Met" means the described mechanism was read in the code; it is not an independent assessment.

| Control | Result | Evidence and gaps |
|---|---|---|
| AC-03 Authentication, MFA, authorization, sessions | **Not met** | Single-user local tool: loopback binding and an optional shared bearer token (`main.py`). No user accounts, MFA, roles or sessions. Must be added before any multi-user or network deployment. |
| CR-02 Secure random numbers | Met | Run ids use `uuid4`, patch ids use `secrets`. `random` is not imported in shipped code. |
| DP-01 Encryption of data at rest | **Not met** | Files under `RUNS_DIR` are plaintext. Records and reports are masked and mode `0600`, but sandboxes and working copies hold the uploaded source unmasked, including any secrets in it, until the run is deleted. No retention limit. Use an encrypted disk and delete finished runs. |
| IV-05 Input validation, XSS, CSRF, SSRF, path traversal | Partly met | Pydantic validation, path containment checks, no raw HTML rendering in the UI, LLM URL limited to HTTPS or loopback. **Gap:** without `API_AUTH_TOKEN`, another web page can send a form upload to the local API. |
| SM-02 Pinned dependencies | Partly met | Direct Python and npm dependencies are pinned exactly; npm has a lockfile. Python transitive dependencies are not locked and no hashes are recorded. |
| LG-01 No sensitive data in logs | Partly met | Audit fields are masked; API keys and tokens are excluded from `Settings` repr. **Gap:** server tracebacks for unexpected errors are not masked. |
| LG-02 Security audit trail | Partly met | Structured `audit.log` (see `api-and-security.md`). Append-only from the application but not tamper-resistant, and not rotated. |

The governance, personnel, physical, incident-response and continuity controls listed as excluded in `controls.json` are organisational and outside this codebase.

## 3. Sign-off

To be completed by the team. No one has signed this yet.

| Role | Name | Date | Signature |
|---|---|---|---|
| Developer 1 (compliance) | | | |
| Developer 2 (ingestion, SAST) | | | |
| Developer 3 (API, storage) | | | |
| Developer 4 (agent, UI) | | | |
