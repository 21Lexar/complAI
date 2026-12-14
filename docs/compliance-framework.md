# Compl-AI PISF 2026 Compliance Framework & Reporting Guide

## 1. Overview

Compl-AI evaluates Python software repositories against a technically assessable subset of **Pakistan's Information Security Framework (PISF) 2026**, issued by **PKCERT** under **NTISB** and backed by the **National Cyber Security Policy 2021** and **CERT Rules 2023**.

Design follows **Separation of Policy and Mechanism**:
- **Policy**: [`backend/compliance/controls.json`](../backend/compliance/controls.json) defines controls, clause references, assessment methods, and scanner rule mappings.
- **Mechanism**:
  - [`ComplianceMapper`](../backend/compliance/mapper.py) validates the catalogue (failing closed with `CompliancePolicyError`) and maps normalized `Finding` objects to controls.
  - [`ComplianceEngine`](../backend/compliance/engine.py) evaluates each control using **Fail-Safe Defaults**.
  - [`ReportGenerator`](../backend/compliance/report.py) applies **Privacy by Design** redaction and produces JSON/Markdown reports and atomic report artifacts.

---

## 2. Fail-Safe Assessment Semantics

Every control is evaluated into one of three deterministic states (`ControlStatus`):

1. **`fail`**: One or more mapped scanner findings were detected (`len(findings) > 0`). Even if a control has `assessment_method: "manual"`, any mapped violation immediately fails the control.
2. **`manual_review`**: Returned whenever automated analysis cannot prove compliance:
   - `assessment_method != "automated"` (e.g., `PISF-CR-02`, `PISF-AC-03`, `PISF-DP-01`, `PISF-IV-05`, `PISF-SM-02`, `PISF-LG-01`, `PISF-LG-02`), **or**
   - Any required scanner in `related_scanner_rules` reported `failed`, `skipped`, or had an unknown status (`scanner_statuses is None`).
3. **`pass`**: `assessment_method == "automated"`, every required scanner completed cleanly (`ScannerExecutionStatus.COMPLETED`), and zero mapped findings were detected.

> **Why `PISF-CR-02` (CSPRNG) stays `manual` with `bandit:B311` mapped:**  
> Static analysis (`bandit:B311`) reliably catches `random.*` misuse and fails `PISF-CR-02`, but the absence of `B311` cannot prove that all security tokens/nonces use `secrets` or `os.urandom`. Therefore, clean scans default to `manual_review`.

> **Why `bandit:B603` is intentionally unmapped:**  
> Bandit `B603` (`subprocess_without_shell_equals_true`) fires as an informational notice even on secure `subprocess.run([...], shell=False)` invocations (including Compl-AI's own `sast.py` and `dependencies.py`). Shell-injection violations are covered by `B602`, `B604`, `B605`, `B607`, and Semgrep `subprocess-shell-true` under `PISF-IV-02`.

---

## 3. Compliance Score Formula

From `ComplianceEngine.calculate_summary()`:

$$\text{compliance\_score} = \text{round}\left(\frac{\text{passed}}{\text{passed} + \text{failed}} \times 100.0,\ 1\right)$$

- `manual_review` controls are excluded from the denominator so unassessed procedural/architectural controls neither artificially inflate nor penalize the automated score, while remaining prominently counted in `ComplianceSummary.manual_review`.
- If `passed + failed == 0`, `compliance_score` is `None` (`N/A` in Markdown).

---

## 4. Control Catalogue Coverage

### Assessed Controls (20 Controls Across 6 Software-Relevant PISF 2026 Domains)
- **Essential Identity and Access Management (IAM):** `PISF-AC-01` (Hardcoded Secrets), `PISF-AC-02` (Default Credentials), `PISF-AC-03` (Auth/MFA/Authorization/Sessions — `manual`).
- **Essential Data Protection and Privacy:** `PISF-CR-01` (Weak Crypto), `PISF-CR-02` (CSPRNG — `B311` + `manual`), `PISF-DP-01` (Sensitive Data & PII at Rest — `manual`).
- **Essential System and Communication Protection:** `PISF-SC-01` (TLS & Encryption in Transit), `PISF-SC-02` (`0.0.0.0` Network Binding), `PISF-CM-01` (Debug Modes), `PISF-CM-02` (CORS), `PISF-CM-03` (File Permissions & Temp Storage).
- **Essential Secure Software Development Life Cycle (SSDLC):** `PISF-IV-01` (SQL Injection), `PISF-IV-02` (Command/Subprocess Injection), `PISF-IV-03` (Dynamic Code Execution `eval`/`exec` & Unsafe Deserialization `pickle`/`marshal`/`yaml.load`), `PISF-IV-04` (Secure Error Handling `B110`), `PISF-IV-05` (XSS/CSRF/SSRF/Path Traversal — `manual`).
- **Essential Supply Chain Management:** `PISF-SM-01` (Known CVEs via `pip-audit`), `PISF-SM-02` (Pinned Dependencies — `manual`).
- **Essential Audit Controls:** `PISF-LG-01` (No Secrets in Logs — `manual`), `PISF-LG-02` (Security Event Audit Trails — `manual`).

### Excluded Out-of-Scope Domains (`excluded_controls`)
Organizational/infrastructure PISF 2026 domains that cannot be verified from source code (`Governance`, `Asset & Risk Management`, `Security Training`, `Personnel Vetting`, `Incident Response`, `Physical Security`, `Data Centre & Web Hosting`, `Business Continuity`, and `CII Protection`) are explicitly documented in `excluded_controls` and included in generated `ComplianceReport` outputs.

---

## 5. Privacy by Design & Report Artifact Security

- **Secret Redaction (`mask_sensitive_content`):** Redacts private key blocks/headers, AWS keys (`AKIA`/`ASIA`), GitHub tokens (`gh[pousr]_`/`github_pat_`), Stripe live keys (`sk_live_`/`rk_live_`), Slack tokens (`xox...`), Google API keys (`AIza...`), Bearer tokens, JWTs, `key=value` credential assignments, and 32–64 char hex secrets.
- **Unmapped Findings Visibility:** Any scanner findings not matched to a control are redacted and included in `ComplianceReport.unmapped_findings` (`unmapped_findings_count`) so no finding is silently dropped.
- **Before vs. After Delta:** When `previous_summary` and `finding_comparison` are passed to `assemble_report()`, `ComplianceReport.comparison_summary` records baseline vs. current scores, `score_delta`, and `resolved`/`unchanged`/`introduced` finding IDs.
- **Markdown Sanitization & Atomic Persistence:** `to_markdown()` strips control characters and backticks from untrusted project/file metadata; `save_report_artifacts()` and `load_report()` validate `run_id`, verify containment under `RUNS_DIR/reports` via `verify_path_within_sandbox()`, and write atomically (`chmod 0o600` + `os.replace`).
