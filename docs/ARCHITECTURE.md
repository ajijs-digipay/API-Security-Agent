# DigiPay API Security Agent — System Architecture (Deliverable D-02)

## 1. High-Level Architecture

```
+-------------------------------------------------------------------------+
|                    React + TypeScript Security Console                  |
|  Dashboard | Importer & Diff | Endpoints | Auth/Envs | AI Tests | Scans |
|  Findings & Retesting | Reports & Jenkins CI/CD | Role Switcher (RBAC)  |
+------------------------------------+------------------------------------+
                                     | REST / JSON (CORS + Role Headers)
+------------------------------------v------------------------------------+
|                         FastAPI Backend (Python)                        |
|                                                                         |
|  +-----------------+   +------------------+   +----------------------+  |
|  | Postman v2.1.0  |   | OpenAPI 3/2      |   | Doc Comparison       |  |
|  | Parser (FR-001) |   | Parser (FR-002)  |   | Engine (FR-002)      |  |
|  +-----------------+   +------------------+   +----------------------+  |
|                                                                         |
|  +-----------------+   +------------------+   +----------------------+  |
|  | AI Test &       |   | Security Scanner |   | Risk Classifier &    |  |
|  | Triage Engine   |   | & Safety Guard   |   | Retesting Engine     |  |
|  | (FR-005, 8.3)   |   | (FR-004, FR-006) |   | (FR-007, FR-008, 11) |  |
|  +--------+--------+   +----+--------+----+   +----------+-----------+  |
|           |                 |        |                   |              |
|  +--------v--------+   +----v----+   |        +----------v-----------+  |
|  | Optional LLM    |   | Built-in|   |        | Report Engine        |  |
|  | API (PII masked)|   | HTTP    |   |        | XLSX / CSV / JSON /  |  |
|  +-----------------+   | Scanner |   |        | HTML (FR-010)        |  |
|                        +---------+   |        +----------------------+  |
|                                      v                                  |
|                        +----------------------+                         |
|                        | Optional OWASP ZAP   |                         |
|                        | Adapter (API/Health) |                         |
|                        +----------------------+                         |
+------------------------------------+------------------------------------+
                                     | SQLAlchemy ORM
+------------------------------------v------------------------------------+
|              SQLite (Dev/MVP) / PostgreSQL (Production)                 |
|  Projects | Imports | Endpoints | Auth Vault (Fernet Encrypted) | Scans |
|  Test Cases | Findings | Retest History | Audit Logs | Environments     |
+-------------------------------------------------------------------------+
```

## 2. End-to-End Assessment Workflow

1. **Configure Environment & Auth (FR-004, Sec 9):** Admin/QA Lead registers authorized QA/UAT target URLs, rate limits, concurrency, excluded destructive endpoints, and encrypted auth profiles (Primary + Secondary test identities).
2. **Import & Compare (FR-001, FR-002):** QA uploads a Postman v2.1.0 JSON collection and/or Swagger/OpenAPI JSON/YAML spec. Unsupported Postman features (pre-request scripts, dynamic variables) are flagged rather than silently ignored, and a Postman-vs-OpenAPI diff highlights missing/inconsistent endpoints.
3. **Endpoint Discovery (FR-003):** Endpoints are grouped dynamically from Postman folders or OpenAPI tags. Missing module metadata becomes `Unassigned`; no predefined modules are injected.
4. **AI Security Test Generation (FR-005):** The AI Engine generates OWASP API Security Top 10 scenarios tailored to each endpoint's schema, parameters, auth model, and DigiPay business domain. Generated scenarios remain distinct from executed and verified cases.
5. **Approval & Controlled Scan Execution (FR-006, Sec 9):** QA Lead/Engineer selects passive or active mode and approves execution. The Safety Guard enforces environment authorization, production gate, destructive endpoint exclusions, request-rate limits, and cooperative cancellation.
6. **Vulnerability Analysis & Risk Classification (FR-007, FR-008):** Potential findings include CVSS-informed severity (`Critical`–`Informational`), confidence level, masked request/response evidence, and remediation guidance. QA validates `Potential` findings into `Confirmed` or `False Positive`.
7. **Retesting & Reporting (FR-010, FR-011):** After developer fixes, QA triggers targeted retesting, compares before/after evidence, updates the 8-state lifecycle status, and exports `.xlsx`, `.csv`, `.json`, or `.html` reports.
8. **CI/CD Integration (Sec 8.4):** `Jenkinsfile` and `scripts/jenkins_scan.py` run automated scans against release builds, enforce severity thresholds, and archive reports.

## 3. Security & Privacy Controls

- **Secret Encryption (NFR-003):** Credential values in `auth_profiles` are encrypted at rest using Fernet symmetric authenticated encryption (`cryptography.fernet`) derived from `DIGIPAY_SECRET_KEY`.
- **Evidence & Log Masking (NFR-007):** `Authorization` headers, API keys, JWTs, PAN/account numbers, and PII fields are automatically redacted before persistence, AI prompt construction, or report generation.
- **Role-Based Access Control (NFR-004):** Supports `QA Lead`, `QA Engineer`, `Developer`, `Technical Lead`, and `Administrator` permissions across environment management, scan approval, execution, validation, and lifecycle updates.
- **Production Safety Gate (Sec 9.2):** Environments flagged `is_production=True` cannot be scanned unless `prod_approved=True` and explicitly approved by a `QA Lead` or `Administrator`.
