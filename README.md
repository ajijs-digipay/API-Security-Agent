# DigiPay API Security Agent

Internal AI-assisted API Security Testing platform for **DigiPay.Guru** built with **FastAPI**, **React + TypeScript**, **SQLAlchemy** (SQLite for local MVP / PostgreSQL ready), **OpenPyXL**, **Fernet Secret Vault**, and optional **OWASP ZAP** & **External LLM** adapters.

## Project Structure

- `backend/` — FastAPI application, Postman v2.1.0 & OpenAPI JSON/YAML parsers, collection versioning, dynamic module discovery, authentication mapping, AI OWASP API Top 10 test generator, safety-guarded active/passive HTTP scanner, CVSS risk classifier, retesting engine, and multi-format report generator.
- `frontend/` — React + TypeScript security operations console with dynamic imports, modules, theme, verification, scan approval, finding traceability, and Jenkins guidance.
- `mock_target/` — Controlled vulnerable/fixable DigiPay QA target API for end-to-end acceptance testing and retest verification.
- `samples/` — DigiPay User Onboarding & Core Postman v2.1.0 collection and OpenAPI 3.0.3 YAML fixtures.
- `scripts/jenkins_scan.py` & `Jenkinsfile` — Jenkins CI/CD scan automation and threshold gates.
- `docs/` — [SRS & SOW](docs/SRS_SOW.md) and [System Architecture](docs/ARCHITECTURE.md).

## Quick Start

Port allocation:
- **8080** — Internal Jenkins (existing)
- **8081** — OWASP ZAP tool (existing)
- **8082** — **DigiPay API Security Agent Portal & Backend**
- **8010** — Optional Controlled Mock QA Target

### 1. Build the Frontend Portal (one-time or after UI edits)

```powershell
cd frontend
npm run build
cd ..
```

### 2. Install Backend Dependencies and Browser Runtime (one-time)

```powershell
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
backend\.venv\Scripts\python.exe -m playwright install chromium
```

Web Application Recording uses a controlled Playwright browser. On Windows, Microsoft Edge
is used when available; the Chromium runtime is the fallback.

### 3. Start the DigiPay API Security Agent Portal (port 8082)

```powershell
cd frontend
npm run build
cd ..
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload --port 8082
```

The frontend must be rebuilt after React/TypeScript/CSS changes. Uvicorn serves `frontend/dist`; stopping and restarting it reloads backend changes. For an existing uvicorn process, stop it first, then run the command above again. If the browser shows an old bundle, use a hard refresh or clear the site cache.

Open **`http://127.0.0.1:8082`** in your browser, click **Load DigiPay Sample**, generate AI test cases, and run an approved scan.

### 4. Start the Controlled Mock QA Target (port 8010, optional for local testing)

```powershell
backend\.venv\Scripts\python.exe -m uvicorn mock_target.main:app --port 8010
```

### 5. Optional Frontend Dev Server (hot reload on port 5173)

```powershell
cd frontend
npm run dev
```

## Configuration (Environment Variables)

| Variable | Default | Purpose |
|---|---|---|
| `DIGIPAY_DATABASE_URL` | `sqlite:///./backend/digipay_security.db` | Database URL (set PostgreSQL URL for production) |
| `DIGIPAY_SECRET_KEY` | dev default | Master secret used for Fernet auth token encryption |
| `DIGIPAY_ZAP_BASE_URL` | `http://127.0.0.1:8081` | OWASP ZAP API URL |
| `DIGIPAY_ZAP_API_KEY` | `None` | Optional OWASP ZAP API key |
| `DIGIPAY_AI_API_KEY` | `None` | Optional OpenAI-compatible key for LLM augmentation |
| `DIGIPAY_AI_ALLOW_EXTERNAL` | `false` | Must be `true` to send redacted API metadata externally |

## Running Tests

```powershell
backend\.venv\Scripts\python.exe -m pytest -v
```

If Windows Application Control blocks the virtual-environment `.exe` launchers, use the
`python.exe -m ...` form shown above. The virtual environment's SQLAlchemy package must
also be installed without compiled C extensions (`DISABLE_SQLALCHEMY_CEXT=1`) to avoid
DLL policy blocking.
