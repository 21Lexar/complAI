# Ingestion, sandboxing and SAST

Owner: Developer 2. Code: `backend/ingestion/`, `backend/utils/security.py`,
`backend/utils/paths.py`, `backend/scanners/sast.py`, `semgrep_rules/`.
Tests: `tests/test_sast.py`.

## Pipeline

`ingest_project(archive, run_id)` returns `(sandbox, project_tree)`:

1. Archive checks, before anything is written: size (`MAX_UPLOAD_MB`), entry
   count, per-file and total size, compression ratio, path traversal, depth,
   unsafe names, symlink entries, and duplicate or case-colliding names.
2. Entry-by-entry extraction with a byte cap; executable bits are removed.
3. Filtering deletes VCS data, dependency and build directories and binaries.
   Key files (`.pem`, `.key`, ...) are kept so the secrets scanner sees them.
4. A project tree with relative paths only.

A failure at any step leaves no sandbox behind.

## Storage

| Path | Content |
|---|---|
| `RUNS_DIR/sandboxes/<run_id>` | extracted upload, never patched |
| `RUNS_DIR/workcopies/<run_id>` | remediation copy (no symlinks, nothing executable) |

`get_sandbox`, `get_workcopy` and `delete_workcopy` accept only 32-character
hex run ids. Runs created before this layout (under `uploads/`) are not
migrated: upload them again.

## Scanning untrusted code

Uploaded files must not be able to configure the scanners.

| Attack | Defence |
|---|---|
| `.bandit` file skipping tests | `--ini` points at the null device |
| `# nosec`, `# nosemgrep` comments | `--ignore-nosec`, `--disable-nosem` |
| `.semgrepignore`, `.gitignore` | a cleaned copy is scanned, with an empty `.semgrepignore`, and `--no-git-ignore` |
| code hidden in default-excluded folders | the default excludes are replaced |
| project files in the working directory | scanners run from a temporary directory |

Both run as argument lists, never through a shell. Semgrep uses only the rules in
`semgrep_rules/`, with metrics and version checks off. `SEMGREP_BIN` selects the
executable. A scanner failure is reported as an error, so the controls that
depend on it become manual review instead of passing.

## Local rules added for PISF 2026

| Rule id (`python.lang.security.audit.`) | Control |
|---|---|
| `ssl-verify-false` | PISF-SC-01 |
| `insecure-random-token` | PISF-CR-02 |
| `open-redirect-or-ssrf`, `path-traversal` | PISF-IV-05 |
| `sensitive-logging` | PISF-LG-01 |

The taint and name-based rules are heuristics: they follow data within one file
and recognise secrets by variable name. A clean result does not replace the
manual review these controls still require.

A new rule needs three edits: the YAML file, `SEMGREP_RULE_IDS` in `sast.py`
and `backend/compliance/controls.json`.
