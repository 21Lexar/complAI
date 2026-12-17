# Compl-AI Final Test Report

Date: 2026-12-17. LLM: Gemini `gemini-3.5-flash-lite` (free tier). Test subjects: `tests/fixtures/vulnerable_app` and `secure_app`.

## Results

| Check | Result |
|---|---|
| Test suite | 236 passed, none skipped (no network LLM, `.env` ignored) |
| Self-audit (`scripts/self_audit.py`) | all 13 automated controls pass |
| Planted flaws found | 18 of 18 in the vulnerable app |
| Secure app | score 100.0, no control failed; 2 low, unmapped Bandit notes on `subprocess` |
| Control mapping | every finding is mapped or listed as unmapped; score matches passed / (passed + failed) |
| Vulnerable app after remediation | score 18.8 → 92.9; 75 findings resolved, 2 unchanged, 1 introduced (informational B603) |
| Patches | 27 applied, 2 rejected in review, 1 refused automatically (would have crashed the route) |
| Patched dependencies | no known vulnerabilities in an independent `pip-audit` run |
| Originals | byte-identical to the fixtures |
| Secrets in reports, run files, audit log | none of the planted values found |
| Browser UI (Brave) | token prompt, upload, propose, approve, rescan, chat, tabs, exports, delete: passed, no console errors |

The exported compliance report for the remediation run is in `runs/final-test/` (not committed).

## Remaining after remediation

- `PISF-IV-05` still fails: Semgrep does not recognise the host allowlist added to the proxy route. Needs a human decision.
- B404 and B603: informational notes on using `subprocess`.
- Not detected by any scanner: `ALLOWED_HOSTS = ["*"]` in `settings.py`.

## Review of the LLM patches

A higher score does not mean the code is right. The patched app was read, syntax-checked and rescanned, **not run**.

| Patched code | Concern |
|---|---|
| `/calc` uses `ast.literal_eval` | safe, but arithmetic such as `2*3` no longer works |
| `/run` | the feature was removed rather than fixed |
| `/proxy` allowlist | placeholder host names; redirects are still followed, which can bypass the list |
| `/ping` | a host starting with `-` is still accepted and read as a `ping` option |
| `generate_token` | SHA-256 of a user id is still predictable; use `secrets` |
| password hashing | PBKDF2 with 100,000 iterations is low; use at least 600,000 or scrypt |
| `/file` | crashes when `name` is missing |
| secrets moved to environment variables | unset variables give `None`; the old values are exposed and must be rotated |

## Defects found by this testing and fixed

1. Config scanner reported `DEBUG` in comments and docstrings (5 false positives).
2. Bandit B307 (`eval`) was not mapped to any control.
3. Tests read the real `.env` and called the live LLM.
4. A rate limit was retried for every finding and shown as a generic error.
5. Dependency patches chose still-vulnerable or unpinned versions.
6. A patch could use a module the file never imports.
7. Applied patches hid the other findings they listed, even after a rescan.
8. Findings that survived a patch blocked other findings in the same file.
9. Before/after comparison counted moved lines as new findings.
10. The report masked its own run id.
11. The per-run cap of 20 patches was too low for the sample app (now 40).

## Not tested

Anthropic and OpenAI providers, `app.py --desktop`, `npm run dev`, Windows, and projects other than the two fixtures.
