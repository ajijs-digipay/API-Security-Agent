import json
import re
from typing import Any
import httpx

from ..config import settings
from ..security_utils import mask_dict


OWASP_API_TOP_10 = [
    ("API1:2023 Broken Object Level Authorization", "bola_idor", "High"),
    ("API2:2023 Broken Authentication", "auth_missing", "Critical"),
    ("API3:2023 Broken Object Property Level Authorization", "mass_assignment", "High"),
    ("API4:2023 Unrestricted Resource Consumption", "rate_limiting", "Medium"),
    ("API5:2023 Broken Function Level Authorization", "bfla_privilege", "Critical"),
    ("API6:2023 Unrestricted Access to Sensitive Business Flows", "business_flow", "High"),
    ("API7:2023 Server Side Request Forgery", "ssrf_probe", "High"),
    ("API8:2023 Security Misconfiguration", "security_headers", "Low"),
    ("API9:2023 Improper Inventory Management", "inventory_check", "Medium"),
    ("API10:2023 Unsafe Consumption of APIs", "error_disclosure", "Medium"),
]


def _has_id_param(endpoint: Any) -> bool:
    if re.search(r"\{[^}]*(id|user|account|wallet|txn|kyc)[^}]*\}", endpoint.path_template, re.IGNORECASE):
        return True
    for p in (endpoint.query_params or []) + (endpoint.path_params or []):
        if re.search(r"(id|user|account|wallet|txn|kyc)", str(p.get("key", "")), re.IGNORECASE):
            return True
    return False


def _has_url_param(endpoint: Any) -> bool:
    serialized = json.dumps({"q": endpoint.query_params, "b": endpoint.request_body}).lower()
    return any(k in serialized for k in ("callback", "webhook", "redirect", "url", "uri", "image_url"))


def _is_privileged_or_admin(endpoint: Any) -> bool:
    text = f"{endpoint.path_template} {endpoint.api_name}".lower()
    return any(k in text for k in ("admin", "approve", "verify", "status", "payout", "internal", "config", "kyc"))


def _deterministic_scenarios(endpoint: Any, include_categories: set[str] | None = None) -> list[dict[str, Any]]:
    scenarios: list[dict[str, Any]] = []
    method = endpoint.method.upper()
    path = endpoint.path_template
    mod_id = endpoint.module_id
    auth_required = endpoint.auth_type.lower() != "none" or "login" not in path.lower() and "register" not in path.lower()

    def add(cat: str, check_key: str, risk: str, title: str, pre: str, steps: list[str], data: dict, expected: str):
        if include_categories and cat not in include_categories:
            return
        scenarios.append({
            "security_category": cat,
            "check_key": check_key,
            "risk_level": risk,
            "test_scenario": title,
            "preconditions": pre,
            "test_steps": steps,
            "required_test_data": data,
            "expected_result": expected,
            "generation_source": "AI-Assisted",
        })

    # API2: Broken Authentication (Missing + Invalid + Scheme mismatch)
    if auth_required:
        add(
            "API2:2023 Broken Authentication",
            "auth_missing",
            "Critical",
            f"Verify {method} {path} rejects requests without an authentication token",
            f"Endpoint {endpoint.api_name} ({mod_id}) requires valid {endpoint.auth_type} credentials.",
            [
                f"Send {method} request to {path} with Authorization/API-Key header removed.",
                "Inspect HTTP response status code and payload.",
            ],
            {"headers": "Omit Authorization"},
            "API must return 401 Unauthorized or 403 Forbidden and never expose customer or transaction data.",
        )
        add(
            "API2:2023 Broken Authentication",
            "auth_invalid",
            "High",
            f"Verify {method} {path} rejects tampered, invalid, or expired tokens",
            "Configured invalid/expired test token available.",
            [
                f"Send {method} request to {path} with tampered JWT/Bearer token.",
                "Verify token signature and expiry validation are enforced.",
            ],
            {"token": "Bearer invalid.expired.token"},
            "API must reject invalid/expired tokens with HTTP 401 and generic error message.",
        )
        add(
            "API2:2023 Broken Authentication",
            "auth_scheme_mismatch",
            "High",
            f"Verify {method} {path} rejects incorrect authorization schemes (e.g. Basic instead of Bearer)",
            "Endpoint expects Bearer/OAuth2 authentication.",
            [
                f"Send {method} request to {path} using 'Authorization: Basic dGVzdDp0ZXN0'.",
                "Verify strict scheme checking.",
            ],
            {"authorization": "Basic <encoded>"},
            "API must return HTTP 401/403 and not fall back to unauthenticated execution.",
        )

    # API1: BOLA / IDOR
    if _has_id_param(endpoint) or method in ("GET", "PUT", "PATCH", "DELETE"):
        add(
            "API1:2023 Broken Object Level Authorization",
            "bola_idor",
            "Critical",
            f"Test cross-user object access (BOLA/IDOR) on {method} {path}",
            "Two isolated test accounts exist (User A primary, User B secondary).",
            [
                "Authenticate as User A.",
                f"Invoke {method} {path} substituting User B's user/wallet/KYC identifier.",
                "Compare response status and body against User B's record.",
            ],
            {"primary_user": "usr_1001", "target_object_id": "usr_1002"},
            "API must deny cross-user access with HTTP 403 Forbidden or 404 Not Found.",
        )

    # API3: BOPLA / Mass Assignment
    if method in ("POST", "PUT", "PATCH"):
        add(
            "API3:2023 Broken Object Property Level Authorization",
            "mass_assignment",
            "High",
            f"Test mass assignment of privileged properties on {method} {path}",
            "Endpoint accepts JSON payload.",
            [
                f"Send {method} {path} with extra privileged fields (role='admin', kyc_status='VERIFIED', balance=999999, is_verified=true).",
                "Fetch resource or inspect response to verify privileged fields were ignored/rejected.",
            ],
            {"extra_fields": {"role": "admin", "kyc_status": "VERIFIED", "balance": 999999}},
            "API must reject or strip unauthorized fields (400/422 or unchanged privilege state).",
        )

    # API4: Unrestricted Resource Consumption
    add(
        "API4:2023 Unrestricted Resource Consumption",
        "rate_limiting",
        "Medium",
        f"Validate rate limiting and burst protection on {method} {path}",
        "Scan safety rate limit configured for QA/UAT target.",
        [
            f"Send bounded burst of consecutive {method} requests to {path}.",
            "Check for HTTP 429 Too Many Requests or rate-limit headers (X-RateLimit-Limit / Retry-After).",
        ],
        {"burst_count": 8},
        "API enforces rate limiting or exposes explicit throttling controls on sensitive DigiPay flows.",
    )

    # API5: BFLA
    if _is_privileged_or_admin(endpoint):
        add(
            "API5:2023 Broken Function Level Authorization",
            "bfla_privilege",
            "Critical",
            f"Test Broken Function Level Authorization (BFLA) on privileged endpoint {method} {path}",
            "Standard customer test token is available.",
            [
                f"Invoke {method} {path} using a standard low-privilege customer token.",
                "Verify administrative/approver action is blocked.",
            ],
            {"role": "customer"},
            "API must enforce role checks and return HTTP 403 Forbidden for non-privileged callers.",
        )

    # API6: Sensitive Business Flows (DigiPay fintech domain)
    sensitive_haystack = f"{endpoint.module_name} {endpoint.api_name} {endpoint.path_template}".lower()
    if any(token in sensitive_haystack for token in (
        "payment", "wallet", "balance", "transfer", "payout", "withdraw",
        "transaction", "kyc", "identity", "profile", "account", "order",
    )):
        add(
            "API6:2023 Unrestricted Access to Sensitive Business Flows",
            "input_injection",
            "High",
            f"Validate business-flow input integrity and injection resilience on {method} {path}",
            f"Endpoint belongs to sensitive DigiPay module {endpoint.module_name} ({mod_id}).",
            [
                f"Submit negative amounts, malformed identifiers, and controlled SQL/NoSQL metacharacters to {method} {path}.",
                "Verify strict schema/business-rule validation and absence of DB/stack errors.",
            ],
            {"payload_probe": "' OR '1'='1", "negative_amount": -100},
            "API rejects invalid business inputs with HTTP 400/422 and no backend error disclosure.",
        )

    # API7: SSRF
    if _has_url_param(endpoint):
        add(
            "API7:2023 Server Side Request Forgery",
            "ssrf_probe",
            "High",
            f"Test SSRF URL validation on callback/URL parameters in {method} {path}",
            "Endpoint accepts URL/webhook/redirect fields.",
            [
                f"Submit internal loopback/metadata URL (http://169.254.169.254/latest/meta-data/) in URL parameter on {path}.",
                "Observe whether server rejects private IP ranges.",
            ],
            {"url_probe": "http://169.254.169.254/latest/meta-data/"},
            "API must validate allowlisted schemes/domains and reject internal/link-local addresses.",
        )

    # API8: Security Misconfiguration (Headers & TLS)
    add(
        "API8:2023 Security Misconfiguration",
        "security_headers",
        "Low",
        f"Inspect HTTP security headers, CORS policy, and server banner exposure on {method} {path}",
        "Endpoint reachable on QA/UAT target.",
        [
            f"Send {method} request to {path} and inspect response headers.",
            "Check for X-Content-Type-Options, Cache-Control: no-store, Strict-Transport-Security, CORS wildcards, and Server/X-Powered-By leakage.",
        ],
        {},
        "Responses include hardening headers and avoid permissive CORS or technology banner leakage.",
    )

    # API9: Improper Inventory Management
    if any(v in path.lower() for v in ("/v1/", "/v2/", "/beta", "/debug", "/test")):
        add(
            "API9:2023 Improper Inventory Management",
            "inventory_check",
            "Medium",
            f"Verify API versioning and deprecated/debug route controls for {path}",
            "Compare Postman collection and OpenAPI documentation inventory.",
            [
                f"Verify {path} is documented in the approved OpenAPI specification.",
                "Ensure deprecated/debug routes are disabled or strictly authenticated.",
            ],
            {},
            "All exposed versions and paths match approved OpenAPI inventory.",
        )

    # API10: Unsafe Consumption / Error Disclosure
    add(
        "API10:2023 Unsafe Consumption of APIs",
        "error_disclosure",
        "Medium",
        f"Check error handling and stack-trace/PII disclosure on malformed requests to {method} {path}",
        "Authorized test environment.",
        [
            f"Send malformed JSON / unexpected types to {method} {path}.",
            "Analyze error payload for stack traces, SQL queries, file paths, or sensitive tokens.",
        ],
        {"malformed_body": "{invalid_json"},
        "API returns sanitized structured error responses without internal stack traces or PII.",
    )

    return scenarios


def generate_test_cases_for_endpoint(endpoint: Any, include_categories: list[str] | None = None) -> list[dict[str, Any]]:
    cat_set = set(include_categories) if include_categories else None
    scenarios = _deterministic_scenarios(endpoint, cat_set)

    # Optional external LLM augmentation when explicitly enabled & configured (Section 9.5 privacy control)
    if settings.ai_api_key and settings.ai_allow_external:
        try:
            safe_meta = mask_dict({
                "module": endpoint.module_name,
                "api_name": endpoint.api_name,
                "method": endpoint.method,
                "path_template": endpoint.path_template,
                "auth_type": endpoint.auth_type,
                "query_params": endpoint.query_params,
                "path_params": endpoint.path_params,
            })
            prompt = (
                "Generate 1 concise fintech API business-logic security test scenario in JSON "
                "with keys: security_category, test_scenario, preconditions, test_steps (array), expected_result, risk_level. "
                f"Endpoint metadata (redacted): {json.dumps(safe_meta)}"
            )
            resp = httpx.post(
                f"{settings.ai_base_url.rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {settings.ai_api_key}"},
                json={
                    "model": settings.ai_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.2,
                },
                timeout=8.0,
            )
            if resp.status_code == 200:
                content = resp.json()["choices"][0]["message"]["content"]
                parsed = json.loads(content)
                if isinstance(parsed, dict) and parsed.get("test_scenario"):
                    scenarios.append({
                        "security_category": parsed.get("security_category", "API6:2023 Unrestricted Access to Sensitive Business Flows"),
                        "check_key": "business_flow",
                        "risk_level": parsed.get("risk_level", "High"),
                        "test_scenario": parsed["test_scenario"],
                        "preconditions": parsed.get("preconditions", "Authorized QA environment."),
                        "test_steps": parsed.get("test_steps", ["Execute scenario against QA target"]),
                        "required_test_data": {},
                        "expected_result": parsed.get("expected_result", "Business rule enforced."),
                        "generation_source": "LLM-Augmented",
                    })
        except Exception:
            pass

    return scenarios


def analyze_finding_with_ai(finding_title: str, check_key: str, method: str, endpoint_url: str, evidence: dict[str, Any]) -> tuple[str, str]:
    remediation_map = {
        "auth_missing": "Enforce authentication middleware globally and deny unauthenticated access by default (HTTP 401).",
        "auth_invalid": "Validate JWT signature, issuer, audience, and expiration strictly; reject malformed or expired tokens.",
        "auth_scheme_mismatch": "Accept only the configured authorization scheme (e.g., Bearer) and reject fallback schemes.",
        "bola_idor": "Enforce object-level ownership checks comparing authenticated subject ID against the requested resource owner.",
        "bfla_privilege": "Enforce role-based access control (RBAC) on administrative/approver endpoints and return HTTP 403.",
        "mass_assignment": "Use strict Pydantic/DTO allowlists for mutable input fields and ignore privileged properties (role, balance, kyc_status).",
        "input_injection": "Use parameterized queries/ORM bindings and strict schema type/range validation (reject negative amounts and metacharacters).",
        "ssrf_probe": "Validate outbound URLs against an allowlist of domains and block RFC1918/link-local/loopback IP ranges.",
        "rate_limiting": "Apply per-user and per-IP rate limiting (HTTP 429) on onboarding, OTP, wallet, and transfer endpoints.",
        "error_disclosure": "Configure global exception handlers to return sanitized error codes/messages and log stack traces internally only.",
        "security_headers": "Set X-Content-Type-Options: nosniff, Cache-Control: no-store, Strict-Transport-Security, and remove Server/X-Powered-By headers.",
        "tls_transport": "Enforce HTTPS/TLS 1.2+ across all non-local environments and enable HSTS.",
    }
    remediation = remediation_map.get(
        check_key,
        "Apply defense-in-depth validation, strict authorization checks, and verify fix with targeted QA retesting.",
    )
    safe_evidence = mask_dict(evidence)
    analysis = (
        f"Evidence-grounded assessment for {method} {endpoint_url}: "
        f"Automated check '{check_key}' observed HTTP {safe_evidence.get('status_code', 'N/A')} "
        f"({safe_evidence.get('observation', 'unexpected security behavior')}). "
        f"QA validation is required to confirm exploitability before marking Confirmed."
    )
    return analysis, remediation


def generate_executive_summary(stats: dict[str, Any]) -> str:
    total_apis = stats.get("total_apis", 0)
    tested_apis = stats.get("tested_apis", 0)
    crit = stats.get("critical", 0)
    high = stats.get("high", 0)
    med = stats.get("medium", 0)
    low = stats.get("low", 0)
    confirmed = stats.get("confirmed", 0)
    potential = stats.get("potential", 0)

    posture = "Needs Immediate Remediation" if (crit > 0 or high > 0) else ("Moderate Risk" if med > 0 else "Healthy")
    return (
        f"Security posture is rated '{posture}'. Out of {total_apis} discovered DigiPay API endpoints, "
        f"{tested_apis} have been assessed. Findings summary: {crit} Critical, {high} High, {med} Medium, and {low} Low "
        f"({confirmed} confirmed, {potential} pending QA validation). "
        f"Prioritize remediation of Critical/High authentication, BOLA, and business-logic findings before release sign-off."
    )
