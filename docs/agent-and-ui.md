# Compl-AI Agentic Remediation & Claude-Style UI

Owner: Developer 4 (LLM integration, working-copy patching, planner, UI).  
Code:
- [`backend/agent/llm.py`](../backend/agent/llm.py)
- [`backend/agent/patch.py`](../backend/agent/patch.py)
- [`backend/agent/planner.py`](../backend/agent/planner.py)
- [`frontend/`](../frontend/src/App.tsx) (React + Vite + TypeScript + Tailwind)
- [`app.py`](../app.py)
Tests: [`tests/test_remediation.py`](../tests/test_remediation.py).

---

## 1. Running the UI and backend

Needs Node.js and npm. Build once:

```bash
cd frontend && npm ci && npm run build
```

**Single server** (UI and API on one origin):

```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000   # open http://127.0.0.1:8000/
```

**Separate UI server / app window:** start the API as above, then

```bash
python app.py --open      # or --desktop for a Chromium/Edge app window
```

which serves `frontend/dist` on `127.0.0.1:8501`. Open it as `http://localhost:8501`
so it matches `DASHBOARD_ORIGIN` (CORS).

**Development:** `npm run dev` (also port 8501, loopback only). `VITE_API_BASE_URL`
overrides the API address (default `http://127.0.0.1:8000`); a different address
must also be added to `connect-src` in `app.py` and `backend/main.py`.

## 2. LLM Configuration (`.env`)

Remediation fails closed (`503 Remediation is not available`) unless `LLM_API_KEY` is configured.

| Variable | Default | Notes |
|---|---|---|
| `LLM_API_KEY` | unset | Required only when proposing AI patches (`Settings.require_llm_key()`). Never printed in `repr` or logs. |
| `LLM_PROVIDER` | `anthropic` | `anthropic`, `openai`, or `gemini` (via `httpx`, no external SDK bloat). |
| `LLM_MODEL` | provider default | e.g., `claude-opus-5-5`, `gpt-4o-mini`, `gemini-3.8-flash`. |
| `LLM_BASE_URL` | provider default | Must use `https://` (`http://` allowed only for `localhost` / `127.0.0.1`). |
| `LLM_TIMEOUT_SECONDS` | `60` | Bounded `5–300` seconds. |

---

## 3. Human-in-the-Loop Remediation Lifecycle

```
POST /runs/{id}/remediate
   └─► planner.propose_patches(record, workcopy)
          ├─ Prioritize findings: critical -> high -> medium -> low
          ├─ Mask code window via mask_code_for_llm()
          ├─ Request structured JSON PatchSuggestion (HTTPS, <untrusted_code>)
          ├─ Pre-validate unique match + ast.parse / pinned requirements
          └─ Stage StagedPatch in RUNS_DIR/patches/<run_id>.json (chmod 0600)
                │
                ├──► POST /runs/{id}/patches/{patch_id}/approve
                │       └─► patch.apply_patch() writes atomically to WORKCOPIES_DIR/<run_id>
                │
                └──► POST /runs/{id}/patches/{patch_id}/reject
                        └─► Marked rejected; workcopy untouched
   ▼
POST /runs/{id}/rescan
   └─► Rescans WORKCOPIES_DIR/<run_id>, recomputes PISF 2026 score & Before/After delta
```

---

## 4. Security Controls Implemented

### LLM Privacy & Prompt-Injection Defenses (`llm.py`)
- **Double Secret Redaction:** Every outgoing code window passes through both `SecretsScanner` line matching and `mask_sensitive_content()` before reaching the LLM.
- **Untrusted Code Isolation:** Source windows are wrapped in `<untrusted_code>...</untrusted_code>` with system directives to ignore any embedded instructions.
- **Strict Output Validation:** Responses must validate against `PatchSuggestion` (`extra="forbid"`), and `file_path` must match the requested relative target path.
- **Header-Only Auth:** API keys (including Gemini's `x-goog-api-key`) are sent strictly in headers, never URL query strings.

### Working-Copy Isolation & Patch Verification (`patch.py`)
- **SR-7 Original Preservation:** `apply_patch()` explicitly refuses any path inside `UPLOAD_DIR` and writes only inside `WORKCOPIES_DIR/<run_id>`.
- **Containment & Symlink Guard:** Resolves paths via `resolve_within_sandbox()` and checks `os.lstat()` to reject symlinks/non-regular files.
- **Syntax & Dependency Safety:** Python files must pass `ast.parse()` + `compile()`; `requirements*.txt` files must contain only pinned `pkg==version` specs and block `--index-url`, `--extra-index-url`, `-e`, `git+`, and URLs.
- **No Raw Secrets in Staged Patches:** `StagedPatch` stores `masked_original_snippet` and masked `diff_preview`; `apply_patch()` matches either raw lines or masked line equivalents cleanly.

### Claude-style UI (`frontend/`)
- **No raw HTML sinks:** everything from uploads or the LLM is rendered as React text. A test rejects `dangerouslySetInnerHTML`, `innerHTML`, `eval` and similar in `frontend/src`.
- **Headers:** `app.py` and `backend/main.py` send a CSP (`script-src 'self'`), `nosniff`, `DENY` framing and `no-referrer`. The Vite dev server sends none, so use it for development only.
- **Dependencies:** exact versions in `package.json` plus `package-lock.json`; check with `npm audit`.
- **Desktop:** `--desktop` opens a plain browser app window, so there is no Electron/Node surface in the renderer.

---

## 5. Masking limits and patch rules
- Masking covers known token formats, private key blocks, values assigned to names containing words such as `secret`, `password` or `token`, and URL credentials. It is pattern based: a secret under an unrelated name can still reach the LLM.
- `.env` files are never sent to the LLM.
- A patch whose replacement contains `[REDACTED` is refused, so placeholders never overwrite real values.
- Anthropic requests use `claude-opus-5-5` by default. On the first-party API a request declined by safety classifiers is retried server-side on a fallback model (`fallbacks: "default"`).
- `GET /api/v1/runs/{id}/patches` returns patches with their masked diffs.
