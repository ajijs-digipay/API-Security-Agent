# DigiPay API Security Agent
## Software Requirement Specification (SRS) & Statement of Work (SOW)

**Document Version:** 1.1  
**Project:** DigiPay API Security Agent  
**Organization:** DigiPay.Guru  
**Prepared By:** QA Team  
**Document Status:** Implemented through Phase 8 – Final QA Acceptance Pending  
**Project Type:** Internal Software Development  
**Priority:** High

---

## 1. Project Overview

### 1.1 Background

DigiPay.Guru currently performs API testing using Postman collections and manual QA validation.

As the number of APIs and business functionalities increases, manual security validation becomes time-consuming and may not provide consistent security coverage across all API endpoints.

The proposed DigiPay API Security Agent is an internal software solution intended to automate and simplify API security assessment.

The application will analyze Postman collections and Swagger/OpenAPI documentation, understand API structures, identify potential security risks, execute approved security test scenarios, and generate detailed vulnerability reports.

The platform will use AI-assisted analysis together with established security testing technologies.

### 1.2 Project Objective

The primary objective is to develop an intelligent API Security Testing Agent that provides functionality similar to the API security testing workflow of Burp Suite.

The system should be capable of:

1. Importing Postman collections and API documentation.
2. Identifying API endpoints and request structures.
3. Understanding authentication and authorization requirements.
4. Generating security test scenarios automatically.
5. Executing approved API security validation.
6. Identifying potential vulnerabilities.
7. Analyzing API responses and security behaviour.
8. Classifying vulnerabilities based on risk and severity.
9. Providing evidence for identified findings.
10. Generating security testing reports.
11. Supporting security retesting after developer fixes.
12. Maintaining historical security testing records.

### 1.3 Business Benefits

- Reduce manual security testing effort.
- Improve API security test coverage.
- Identify potential security weaknesses earlier.
- Standardize security testing across API modules.
- Improve collaboration between QA and Development teams.
- Maintain security testing history for every release.
- Introduce repeatable security testing into CI/CD.
- Reduce dependency on manual security report preparation.

## 2. Project Scope

### 2.1 In Scope

| ID | Module | Scope |
|---|---|---|
| SCOPE-01 | Collection Import | Import Postman JSON collections |
| SCOPE-02 | API Documentation | Import Swagger/OpenAPI JSON and YAML |
| SCOPE-03 | Endpoint Discovery | Identify available API endpoints |
| SCOPE-04 | API Analysis | Analyze methods, parameters, headers and request bodies |
| SCOPE-05 | Authentication | Identify and configure supported authentication |
| SCOPE-06 | Security Test Generation | Generate API security scenarios |
| SCOPE-07 | Security Scanning | Execute approved security scans |
| SCOPE-08 | Vulnerability Detection | Identify potential security weaknesses |
| SCOPE-09 | Risk Classification | Classify findings by severity |
| SCOPE-10 | Evidence Management | Store request/response evidence safely |
| SCOPE-11 | Dashboard | Display testing results |
| SCOPE-12 | Reporting | Generate Excel, CSV, JSON and HTML reports |
| SCOPE-13 | Retesting | Re-execute selected security scenarios |
| SCOPE-14 | Integration | Support Jenkins-based execution |

### 2.2 Out of Scope – Initial Release

- Full Burp Suite feature parity.
- Full replacement of professional penetration testers.
- Unrestricted internet-wide vulnerability scanning.
- Production vulnerability scanning without explicit authorization.
- Mobile application security testing.
- Network infrastructure penetration testing.
- Automated exploitation of vulnerabilities.
- Destructive business transactions.
- Advanced GraphQL and SOAP testing unless separately approved.
- Automatic remediation of application vulnerabilities.

## 3. Dynamic API Modules

Predefined DigiPay modules are not automatically displayed. Modules are dynamically discovered from Postman folder names, nested folders, OpenAPI tags, or explicitly configured authorized mappings. APIs without module metadata are assigned to `Unassigned`. Import and collection versions preserve historical module/API references.

## 4. Functional Requirements

- **FR-001:** Postman Collection Importer (Collection v2.1.0, variables, headers, params, body, auth, examples, scripts flagging, total count).
- **FR-002:** API Documentation Analyzer (OpenAPI JSON/YAML, schemas, params, auth schemes, response codes, Postman vs OpenAPI comparison).
- **FR-003:** API Endpoint Discovery (Endpoint ID, Module, API Name, Method, URL, Auth, Request Type, Parameters, Security Status, Scan Status; filtering).
- **FR-004:** Authentication & Authorization Validation (missing/invalid/expired tokens, scheme mismatch, RBAC, cross-user BOLA, Bearer & OAuth 2.0, encrypted storage, masked reports).
- **FR-005:** Security Test Case Generation (OWASP API Security Top 10, structured fields, distinction between generated, executed, and verified).
- **FR-006:** Automated Security Scanning (passive & active modes, authorized QA/UAT environments, safety limits, header/auth/input/error/rate/TLS checks).
- **FR-007:** Vulnerability Identification (structured findings, confidence level, validation status separating potential vs confirmed).
- **FR-008:** Risk Classification (Critical/High/Medium/Low/Informational, CVSS + business impact).
- **FR-009:** Security Dashboard (KPIs, severity counts, coverage by module, filters by project/release/module/date).
- **FR-010:** Security Reporting (Excel `.xlsx`, CSV `.csv`, JSON `.json`, HTML `.html` with all 12 sections).
- **FR-011:** Retesting Management (re-run failed scenarios, compare before/after, update status across 8 lifecycle states, preserve history).

## 5. Non-Functional & Control Requirements

- **NFR-001..NFR-010:** Concurrency, scalability, encryption at rest, RBAC, auditability, interrupted scan tracking, sensitive data masking, scanner health status, modularity, Jenkins automation.
- **Security & Operational Controls:** Authorized environments only, explicit production approval, secrets encryption, token masking, AI PII redaction, rate/execution limits, destructive operation exclusion, isolated test accounts, audit logging, scan stop/cancel control.
