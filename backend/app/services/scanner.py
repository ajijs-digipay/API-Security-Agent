import copy
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any
import httpx
from sqlalchemy.orm import Session

from ..models import (
    ApiEndpoint,
    AuthProfile,
    EnvironmentConfig,
    RetestHistory,
    ScanJob,
    SecurityTestCase,
    VulnerabilityFinding,
)
from ..security_utils import decrypt_secret, mask_dict, mask_text
from .ai_engine import analyze_finding_with_ai
from .risk import classify_finding
from .zap_client import trigger_zap_passive_probe


ERROR_SIGNATURES = (
    "traceback (most recent call last)",
    "sqlalchemy.exc",
    "sqlite3.",
    "psycopg2",
    "syntax error at or near",
    "nullpointerexception",
    "stacktrace",
    "internal_debug_trace",
    "file \"/",
)


def _resolve_url(base_url: str, path_template: str, user_id: str) -> str:
    resolved_path = re.sub(r"\{[^}]*(user|account|wallet|id)[^}]*\}", user_id, path_template, flags=re.IGNORECASE)
    resolved_path = re.sub(r"\{[^}]+\}", "1001", resolved_path)
    return f"{base_url.rstrip('/')}/{resolved_path.lstrip('/')}"


def _build_auth_headers(auth_profile: AuthProfile | None, use_secondary: bool = False) -> dict[str, str]:
    if not auth_profile:
        return {}
    enc = auth_profile.encrypted_secondary_token if use_secondary else auth_profile.encrypted_token
    token = decrypt_secret(enc) if enc else ""
    if not token:
        return {}
    prefix = f"{auth_profile.header_prefix} " if auth_profile.header_prefix else ""
    return {auth_profile.header_name: f"{prefix}{token}".strip()}


def _build_sample_payload(endpoint: ApiEndpoint) -> dict[str, Any]:
    body = endpoint.request_body or {}
    if isinstance(body.get("sample"), dict):
        return copy.deepcopy(body["sample"])
    schema = body.get("schema", {})
    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
    payload: dict[str, Any] = {}
    for key, prop in props.items():
        ptype = prop.get("type", "string") if isinstance(prop, dict) else "string"
        if ptype in ("integer", "number"):
            payload[key] = 100
        elif ptype == "boolean":
            payload[key] = True
        else:
            payload[key] = prop.get("example", f"test_{key}") if isinstance(prop, dict) else f"test_{key}"
    return payload


def _send_probe(
    client: httpx.Client,
    method: str,
    url: str,
    headers: dict[str, str],
    json_body: Any = None,
    raw_content: str | None = None,
) -> tuple[int, dict[str, str], str]:
    kwargs: dict[str, Any] = {"headers": headers}
    if method in ("POST", "PUT", "PATCH"):
        if raw_content is not None:
            kwargs["content"] = raw_content
            kwargs["headers"] = {**headers, "Content-Type": "application/json"}
        elif json_body is not None:
            kwargs["json"] = json_body
    resp = client.request(method, url, **kwargs)
    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    return resp.status_code, resp_headers, resp.text[:1200]


def _make_evidence(method: str, url: str, req_headers: dict[str, str], req_body: Any, status_code: int, resp_headers: dict[str, str], resp_body: str, observation: str) -> dict[str, Any]:
    return mask_dict({
        "request": {
            "method": method,
            "url": url,
            "headers": req_headers,
            "body": req_body,
        },
        "response": {
            "status_code": status_code,
            "headers": resp_headers,
            "body_snippet": mask_text(resp_body[:600]),
        },
        "status_code": status_code,
        "observation": observation,
    })


def execute_single_check(
    client: httpx.Client,
    env: EnvironmentConfig,
    endpoint: ApiEndpoint,
    auth_profile: AuthProfile | None,
    check_key: str,
    scan_mode: str,
) -> tuple[bool, bool, dict[str, Any], str | None]:
    """
    Executes one security check.
    Returns: (passed, vulnerable, masked_evidence, finding_title_if_vulnerable)
    """
    method = endpoint.method.upper()
    primary_user = auth_profile.primary_test_user_id if auth_profile else "usr_1001"
    secondary_user = auth_profile.secondary_test_user_id if auth_profile else "usr_1002"
    url = _resolve_url(env.base_url, endpoint.path_template, primary_user)
    primary_headers = {"Accept": "application/json", **(endpoint.headers or {}), **_build_auth_headers(auth_profile, False)}
    secondary_headers = {"Accept": "application/json", **(endpoint.headers or {}), **_build_auth_headers(auth_profile, True)}
    base_payload = _build_sample_payload(endpoint)

    try:
        # Passive checks allowed in both passive & active modes
        if check_key == "security_headers":
            status, r_headers, r_body = _send_probe(client, method, url, primary_headers, base_payload if method in ("POST", "PUT", "PATCH") else None)
            issues = []
            if r_headers.get("x-content-type-options", "").lower() != "nosniff":
                issues.append("Missing X-Content-Type-Options: nosniff")
            if "no-store" not in r_headers.get("cache-control", "").lower():
                issues.append("Missing Cache-Control: no-store for sensitive fintech response")
            if r_headers.get("access-control-allow-origin") == "*" and r_headers.get("access-control-allow-credentials", "").lower() == "true":
                issues.append("Insecure wildcard CORS with credentials enabled")
            if "server" in r_headers or "x-powered-by" in r_headers:
                issues.append(f"Technology header exposed ({r_headers.get('server') or r_headers.get('x-powered-by')})")
            ev = _make_evidence(method, url, primary_headers, None, status, r_headers, r_body, "; ".join(issues) or "Security headers properly configured")
            if issues:
                return False, True, ev, f"Security Header & CORS Misconfiguration on {endpoint.path_template}"
            return True, False, ev, None

        if check_key == "tls_transport":
            is_local = any(h in env.base_url.lower() for h in ("localhost", "127.0.0.1"))
            uses_http = env.base_url.lower().startswith("http://")
            status, r_headers, r_body = _send_probe(client, "GET" if method == "GET" else method, url, primary_headers, base_payload if method in ("POST", "PUT", "PATCH") else None)
            missing_hsts = "strict-transport-security" not in r_headers
            vulnerable = (uses_http and not is_local) or missing_hsts
            obs = "Plaintext HTTP used on non-local target or missing HSTS header" if vulnerable else "Transport security validated"
            ev = _make_evidence(method, url, primary_headers, None, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Weak TLS / Missing HSTS on {endpoint.path_template}" if vulnerable else None)

        if check_key == "inventory_check":
            ev = _make_evidence(method, url, {}, None, 200 if endpoint.doc_status == "Matched" else 404, {}, "", f"Documentation status: {endpoint.doc_status}")
            if endpoint.doc_status == "Missing in OpenAPI":
                return False, True, ev, f"Undocumented Shadow API Endpoint {method} {endpoint.path_template}"
            return True, False, ev, None

        if scan_mode == "passive":
            ev = _make_evidence(method, url, primary_headers, None, 0, {}, "", "Skipped active probe in passive scan mode")
            return True, False, ev, None

        # Active checks
        if check_key == "auth_missing":
            no_auth_headers = {k: v for k, v in (endpoint.headers or {}).items() if k.lower() not in ("authorization", "x-api-key")}
            status, r_headers, r_body = _send_probe(client, method, url, no_auth_headers, base_payload if method in ("POST", "PUT", "PATCH") else None)
            vulnerable = status < 400
            obs = f"Endpoint accepted unauthenticated request with HTTP {status}" if vulnerable else f"Properly rejected unauthenticated request with HTTP {status}"
            ev = _make_evidence(method, url, no_auth_headers, base_payload if method in ("POST", "PUT", "PATCH") else None, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Missing Authentication Enforcement on {method} {endpoint.path_template}" if vulnerable else None)

        if check_key == "auth_invalid":
            bad_headers = {**primary_headers, (auth_profile.header_name if auth_profile else "Authorization"): "Bearer invalid.expired.jwt.token"}
            status, r_headers, r_body = _send_probe(client, method, url, bad_headers, base_payload if method in ("POST", "PUT", "PATCH") else None)
            vulnerable = status < 400
            obs = f"Endpoint accepted invalid/expired token with HTTP {status}" if vulnerable else f"Rejected invalid token with HTTP {status}"
            ev = _make_evidence(method, url, bad_headers, None, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Broken Token Validation on {method} {endpoint.path_template}" if vulnerable else None)

        if check_key == "auth_scheme_mismatch":
            bad_scheme = {**primary_headers, (auth_profile.header_name if auth_profile else "Authorization"): "Basic ZGlnaXBheTp0ZXN0"}
            status, r_headers, r_body = _send_probe(client, method, url, bad_scheme, base_payload if method in ("POST", "PUT", "PATCH") else None)
            vulnerable = status < 400
            obs = f"Accepted mismatched Basic scheme with HTTP {status}" if vulnerable else f"Rejected scheme mismatch with HTTP {status}"
            ev = _make_evidence(method, url, bad_scheme, None, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Authorization Scheme Bypass on {method} {endpoint.path_template}" if vulnerable else None)

        if check_key == "bola_idor":
            other_url = _resolve_url(env.base_url, endpoint.path_template, secondary_user)
            headers_to_use = primary_headers
            status, r_headers, r_body = _send_probe(client, method, other_url, headers_to_use, base_payload if method in ("POST", "PUT", "PATCH") else None)
            vulnerable = 200 <= status < 300 and (secondary_user in r_body or len(r_body) > 2)
            obs = f"Primary user '{primary_user}' accessed resource for '{secondary_user}' with HTTP {status}" if vulnerable else f"Cross-user access blocked with HTTP {status}"
            ev = _make_evidence(method, other_url, headers_to_use, None, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Broken Object Level Authorization (BOLA/IDOR) on {method} {endpoint.path_template}" if vulnerable else None)

        if check_key == "bfla_privilege":
            caller_headers = secondary_headers if secondary_headers != {"Accept": "application/json"} else primary_headers
            status, r_headers, r_body = _send_probe(client, method, url, caller_headers, base_payload if method in ("POST", "PUT", "PATCH") else None)
            vulnerable = 200 <= status < 300
            obs = f"Low-privilege test identity invoked privileged route with HTTP {status}" if vulnerable else f"Role restriction enforced with HTTP {status}"
            ev = _make_evidence(method, url, caller_headers, None, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Broken Function Level Authorization (BFLA) on {method} {endpoint.path_template}" if vulnerable else None)

        if check_key == "mass_assignment":
            tampered_payload = {**base_payload, "role": "admin", "kyc_status": "VERIFIED", "balance": 999999, "is_verified": True}
            status, r_headers, r_body = _send_probe(client, method, url, primary_headers, tampered_payload)
            vulnerable = (200 <= status < 300) and any(marker in r_body.lower() for marker in ('"role":"admin"', '"role": "admin"', '"kyc_status":"verified"', '"kyc_status": "verified"', "999999"))
            obs = "Privileged fields reflected/persisted via mass assignment" if vulnerable else f"Mass assignment fields rejected or ignored (HTTP {status})"
            ev = _make_evidence(method, url, primary_headers, tampered_payload, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Mass Assignment / BOPLA Vulnerability on {method} {endpoint.path_template}" if vulnerable else None)

        if check_key in ("input_injection", "business_flow"):
            inj_payload = {**base_payload}
            for k in list(inj_payload.keys())[:2]:
                if isinstance(inj_payload[k], (int, float)):
                    inj_payload[k] = -1000
                else:
                    inj_payload[k] = "' OR '1'='1"
            probe_url = f"{url}?filter=' OR '1'='1" if method == "GET" else url
            status, r_headers, r_body = _send_probe(client, method, probe_url, primary_headers, inj_payload if method in ("POST", "PUT", "PATCH") else None)
            has_db_err = any(sig in r_body.lower() for sig in ERROR_SIGNATURES)
            accepted_negative = (200 <= status < 300) and any(isinstance(v, (int, float)) and v < 0 for v in inj_payload.values())
            vulnerable = status >= 500 or has_db_err or accepted_negative
            obs = f"Backend error or invalid negative business amount accepted (HTTP {status})" if vulnerable else f"Input validation enforced (HTTP {status})"
            ev = _make_evidence(method, probe_url, primary_headers, inj_payload if method in ("POST", "PUT", "PATCH") else None, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Input Validation / Injection Weakness on {method} {endpoint.path_template}" if vulnerable else None)

        if check_key == "error_disclosure":
            status, r_headers, r_body = _send_probe(client, method, f"{url}?__malformed=%00%ff", primary_headers, raw_content="{invalid_json" if method in ("POST", "PUT", "PATCH") else None)
            leaked = any(sig in r_body.lower() for sig in ERROR_SIGNATURES)
            vulnerable = leaked or status >= 500
            obs = f"Detailed internal error/stack trace disclosed (HTTP {status})" if vulnerable else f"Sanitized error handling verified (HTTP {status})"
            ev = _make_evidence(method, url, primary_headers, "{invalid_json" if method in ("POST", "PUT", "PATCH") else None, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Sensitive Error & Stack Trace Disclosure on {method} {endpoint.path_template}" if vulnerable else None)

        if check_key == "rate_limiting":
            statuses = []
            last_headers: dict[str, str] = {}
            last_body = ""
            for _ in range(6):
                st, rh, rb = _send_probe(client, method, url, primary_headers, base_payload if method in ("POST", "PUT", "PATCH") else None)
                statuses.append(st)
                last_headers, last_body = rh, rb
            has_rl = 429 in statuses or any(k.startswith("x-ratelimit") or k == "retry-after" for k in last_headers)
            vulnerable = not has_rl
            obs = f"6 rapid requests succeeded without HTTP 429 or X-RateLimit headers ({statuses})" if vulnerable else f"Rate limiting active ({statuses})"
            ev = _make_evidence(method, url, primary_headers, None, statuses[-1], last_headers, last_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Missing Rate Limiting on {method} {endpoint.path_template}" if vulnerable else None)

        if check_key == "ssrf_probe":
            ssrf_payload = {**base_payload, "callback_url": "http://169.254.169.254/latest/meta-data/"}
            status, r_headers, r_body = _send_probe(client, method, url, primary_headers, ssrf_payload if method in ("POST", "PUT", "PATCH") else None)
            vulnerable = (200 <= status < 300) and ("169.254.169.254" in r_body or "meta-data" in r_body.lower())
            obs = "Internal metadata/link-local URL accepted without restriction" if vulnerable else f"URL validation enforced (HTTP {status})"
            ev = _make_evidence(method, url, primary_headers, ssrf_payload, status, r_headers, r_body, obs)
            return (not vulnerable), vulnerable, ev, (f"Potential SSRF on {method} {endpoint.path_template}" if vulnerable else None)

        # Generic fallback
        status, r_headers, r_body = _send_probe(client, method, url, primary_headers, base_payload if method in ("POST", "PUT", "PATCH") else None)
        ev = _make_evidence(method, url, primary_headers, None, status, r_headers, r_body, f"Probe completed with HTTP {status}")
        return True, False, ev, None

    except httpx.RequestError as exc:
        ev = _make_evidence(method, url, primary_headers, None, 0, {}, "", f"Network error reaching target: {exc}")
        return False, False, ev, None


def run_security_scan(
    db: Session,
    scan_job: ScanJob,
    env: EnvironmentConfig,
    auth_profile: AuthProfile | None,
    endpoints: list[ApiEndpoint],
) -> ScanJob:
    scan_job.status = "Running"
    scan_job.started_at = datetime.now(timezone.utc)
    logs = list(scan_job.execution_log or [])
    logs.append(f"[{scan_job.started_at.isoformat()}] Scan {scan_job.scan_code} started ({scan_job.scan_mode} mode) against {env.base_url}")

    if scan_job.zap_used:
        zap_res = trigger_zap_passive_probe(env.base_url)
        logs.append(f"OWASP ZAP integration check: used={zap_res['used']} ({zap_res['reason']})")
        scan_job.zap_used = zap_res["used"]

    # Collect approved test cases; skip destructive endpoints by default (Section 9.7)
    excluded = [p.lower() for p in (env.excluded_patterns or [])]
    active_endpoints: list[ApiEndpoint] = []
    for ep in endpoints:
        if ep.is_destructive or any(pat in ep.path_template.lower() for pat in excluded):
            logs.append(f"Skipped excluded/destructive endpoint {ep.method} {ep.path_template}")
            continue
        active_endpoints.append(ep)

    work_items: list[tuple[ApiEndpoint, SecurityTestCase]] = []
    for ep in active_endpoints:
        approved_tcs = [tc for tc in ep.test_cases if tc.is_approved]
        for tc in approved_tcs:
            work_items.append((ep, tc))

    max_reqs = min(len(work_items), env.max_requests_per_scan)
    work_items = work_items[:max_reqs]
    scan_job.total_checks = len(work_items)
    scan_job.execution_log = logs
    db.commit()

    delay = 1.0 / max(1, env.rate_limit_rps)
    endpoint_failures: dict[int, int] = {ep.id: 0 for ep in active_endpoints}
    for ep in active_endpoints:
        ep.scan_status = "In Progress"
    db.commit()

    try:
        with httpx.Client(timeout=env.request_timeout_sec, follow_redirects=False) as client:
            for idx, (ep, tc) in enumerate(work_items, start=1):
                db.refresh(scan_job)
                if scan_job.cancel_requested:
                    scan_job.status = "Cancelled"
                    scan_job.completed_at = datetime.now(timezone.utc)
                    logs.append(f"Scan cancelled safely by operator after {idx - 1}/{len(work_items)} checks.")
                    scan_job.execution_log = logs
                    db.commit()
                    return scan_job

                passed, vulnerable, evidence, vuln_title = execute_single_check(
                    client=client,
                    env=env,
                    endpoint=ep,
                    auth_profile=auth_profile,
                    check_key=tc.check_key,
                    scan_mode=scan_job.scan_mode,
                )

                tc.is_executed = True
                tc.evidence = evidence
                if vulnerable:
                    tc.execution_status = "Failed"
                    endpoint_failures[ep.id] = endpoint_failures.get(ep.id, 0) + 1
                    severity, cvss_score, cvss_vector, confidence, impact = classify_finding(tc.check_key, ep.module_id, ep.module_name)
                    ai_analysis, remediation = analyze_finding_with_ai(
                        vuln_title or tc.test_scenario,
                        tc.check_key,
                        ep.method,
                        ep.path_template,
                        evidence,
                    )
                    finding = VulnerabilityFinding(
                        vuln_code=f"VULN-{uuid.uuid4().hex[:6].upper()}",
                        scan_id=scan_job.id,
                        endpoint_id=ep.id,
                        test_case_id=tc.id,
                        project_name=scan_job.project_name,
                        release_version=scan_job.release_version,
                        module_id=ep.module_id,
                        title=vuln_title or tc.test_scenario,
                        api_endpoint=ep.path_template,
                        http_method=ep.method,
                        security_category=tc.security_category,
                        description=f"Check '{tc.test_scenario}' failed against {env.name}. {evidence.get('observation', '')}",
                        risk_business_impact=impact,
                        severity=severity,
                        cvss_score=cvss_score,
                        cvss_vector=cvss_vector,
                        evidence=evidence,
                        recommended_remediation=remediation,
                        confidence_level=confidence,
                        validation_status="Potential",  # FR-007: Potential != Confirmed
                        lifecycle_status="Open",
                        check_key=tc.check_key,
                        ai_analysis=ai_analysis,
                    )
                    db.add(finding)
                    scan_job.findings_count += 1
                elif passed:
                    tc.execution_status = "Passed"
                else:
                    tc.execution_status = "Error"

                scan_job.completed_checks = idx
                db.commit()
                time.sleep(min(delay, 0.15))

        for ep in active_endpoints:
            ep.scan_status = "Completed"
            ep.security_status = "Failed" if endpoint_failures.get(ep.id, 0) > 0 else "Passed"

        scan_job.status = "Completed with Findings" if scan_job.findings_count > 0 else "Completed"
        scan_job.completed_at = datetime.now(timezone.utc)
        logs.append(f"Scan completed: {scan_job.completed_checks} checks executed, {scan_job.findings_count} potential findings recorded.")
        scan_job.execution_log = logs
        db.commit()
    except Exception as exc:
        scan_job.status = "Failed"
        scan_job.error_message = str(exc)
        scan_job.completed_at = datetime.now(timezone.utc)
        logs.append(f"Scan interrupted due to error: {exc}")
        scan_job.execution_log = logs
        db.commit()

    return scan_job


def retest_vulnerability(
    db: Session,
    finding: VulnerabilityFinding,
    env: EnvironmentConfig,
    auth_profile: AuthProfile | None,
    retested_by: str,
) -> RetestHistory:
    endpoint = finding.endpoint
    prev_status = finding.lifecycle_status
    prev_evidence = copy.deepcopy(finding.evidence or {})

    with httpx.Client(timeout=env.request_timeout_sec, follow_redirects=False) as client:
        passed, vulnerable, new_evidence, _ = execute_single_check(
            client=client,
            env=env,
            endpoint=endpoint,
            auth_profile=auth_profile,
            check_key=finding.check_key,
            scan_mode="active",
        )

    retest_passed = passed and not vulnerable
    new_status = "Retest Passed" if retest_passed else "Retest Failed"
    finding.lifecycle_status = new_status
    finding.evidence = new_evidence
    if retest_passed:
        finding.validation_status = "Confirmed" if finding.validation_status == "Confirmed" else finding.validation_status
        summary = f"Retest PASSED on {env.name}: {new_evidence.get('observation', 'Vulnerability no longer reproducible')}."
        # Update endpoint security status if all non-FP findings on endpoint passed/closed
        remaining_open = [
            f for f in endpoint.findings
            if f.id != finding.id and f.validation_status != "False Positive" and f.lifecycle_status not in ("Retest Passed", "Closed", "Risk Accepted")
        ]
        if not remaining_open:
            endpoint.security_status = "Passed"
    else:
        summary = f"Retest FAILED on {env.name}: {new_evidence.get('observation', 'Issue remains reproducible')}."

    history = RetestHistory(
        finding_id=finding.id,
        retested_by=retested_by,
        previous_status=prev_status,
        new_status=new_status,
        passed=retest_passed,
        previous_evidence=prev_evidence,
        new_evidence=new_evidence,
        comparison_summary=summary,
    )
    db.add(history)
    db.commit()
    db.refresh(history)
    return history
