import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from .config import settings
from .database import Base, SessionLocal, engine, get_db
from .models import (
    ApiEndpoint,
    AuditLog,
    AuthProfile,
    CollectionImport,
    EnvironmentConfig,
    ScanJob,
    SecurityTestCase,
    VulnerabilityFinding,
)
from .schemas import (
    AuditLogOut,
    AuthProfileCreate,
    AuthProfileOut,
    CollectionImportOut,
    EndpointOut,
    EnvironmentCreate,
    EnvironmentOut,
    FindingOut,
    FindingValidationUpdate,
    RetestHistoryOut,
    RetestRequest,
    ScanJobOut,
    ScanLaunchRequest,
    SecurityTestCaseOut,
    TestCaseGenerateRequest,
    TestCaseUpdateRequest,
)
from .security_utils import (
    ActorContext,
    encrypt_secret,
    get_actor,
    mask_secret,
    require_permission,
)
from .services.ai_engine import generate_test_cases_for_endpoint
from .services.parsers import (
    DIGIPAY_MODULES,
    compare_postman_and_openapi,
    parse_openapi_spec,
    parse_postman_collection,
)
from .services.reporting import (
    build_report_payload,
    export_csv_report,
    export_excel_report,
    export_html_report,
    export_json_report,
)
from .services.scanner import retest_vulnerability, run_security_scan
from .services.zap_client import check_zap_health


Base.metadata.create_all(bind=engine)

app = FastAPI(title=settings.app_name, version=settings.app_version)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _log_audit(db: Session, actor: ActorContext, action: str, resource_type: str, resource_id: str = "", details: dict[str, Any] | None = None):
    db.add(AuditLog(
        actor=actor.username,
        role=actor.role,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        details=details or {},
    ))


def _seed_defaults():
    db = SessionLocal()
    try:
        if db.query(EnvironmentConfig).count() == 0:
            db.add(EnvironmentConfig(
                name="DigiPay Local Mock QA Target",
                base_url="http://127.0.0.1:8010",
                env_type="QA",
                is_authorized=True,
                is_production=False,
                prod_approved=False,
                rate_limit_rps=10,
                max_concurrency=3,
                max_requests_per_scan=200,
                request_timeout_sec=8.0,
                excluded_patterns=["/payout/execute", "/transfer/confirm"],
            ))
        if db.query(AuthProfile).count() == 0:
            db.add(AuthProfile(
                name="DigiPay QA Test Identities",
                auth_type="bearer",
                header_name="Authorization",
                header_prefix="Bearer",
                encrypted_token=encrypt_secret("digipay-qa-token-user-1001"),
                encrypted_secondary_token=encrypt_secret("digipay-qa-token-user-1002"),
                primary_test_user_id="usr_1001",
                secondary_test_user_id="usr_1002",
                is_isolated_test_account=True,
            ))
        db.commit()
    finally:
        db.close()


_seed_defaults()


@app.get("/api/health")
def health_check(db: Session = Depends(get_db)):
    zap = check_zap_health()
    running_scans = db.query(ScanJob).filter(ScanJob.status == "Running").count()
    return {
        "status": "healthy",
        "service": settings.app_name,
        "version": settings.app_version,
        "database": "connected",
        "zap": zap,
        "ai_engine": "External LLM + Evidence Guard" if (settings.ai_api_key and settings.ai_allow_external) else "Built-in Security Intelligence",
        "running_scans": running_scans,
    }


# ---------- Environments (FR-006, Section 9) ----------
@app.get("/api/environments", response_model=list[EnvironmentOut])
def list_environments(db: Session = Depends(get_db)):
    return db.query(EnvironmentConfig).order_by(EnvironmentConfig.id.asc()).all()


@app.post("/api/environments", response_model=EnvironmentOut)
def create_environment(
    payload: EnvironmentCreate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("env:write")),
):
    if db.query(EnvironmentConfig).filter(EnvironmentConfig.name == payload.name).first():
        raise HTTPException(status_code=400, detail="Environment name already exists.")
    env = EnvironmentConfig(
        **payload.model_dump(exclude={"prod_approved"}),
        prod_approved=False,  # Always requires explicit QA Lead / Admin approval endpoint
    )
    db.add(env)
    db.flush()
    _log_audit(db, actor, "create_environment", "environment", str(env.id), {"name": env.name, "env_type": env.env_type})
    db.commit()
    db.refresh(env)
    return env


@app.post("/api/environments/{env_id}/approve-prod", response_model=EnvironmentOut)
def approve_production_environment(
    env_id: int,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("scan:approve")),
):
    env = db.query(EnvironmentConfig).filter(EnvironmentConfig.id == env_id).first()
    if not env:
        raise HTTPException(status_code=404, detail="Environment not found.")
    env.prod_approved = True
    env.prod_approved_by = f"{actor.username} ({actor.role})"
    _log_audit(db, actor, "approve_production_env", "environment", str(env.id), {"name": env.name})
    db.commit()
    db.refresh(env)
    return env


# ---------- Auth Vault (FR-004, NFR-003, NFR-007) ----------
def _to_auth_out(p: AuthProfile) -> AuthProfileOut:
    from .security_utils import decrypt_secret
    tok = decrypt_secret(p.encrypted_token) if p.encrypted_token else ""
    sec = decrypt_secret(p.encrypted_secondary_token) if p.encrypted_secondary_token else ""
    return AuthProfileOut(
        id=p.id,
        name=p.name,
        auth_type=p.auth_type,
        header_name=p.header_name,
        header_prefix=p.header_prefix,
        masked_token=mask_secret(tok),
        masked_secondary_token=mask_secret(sec),
        oauth_token_url=p.oauth_token_url,
        primary_test_user_id=p.primary_test_user_id,
        secondary_test_user_id=p.secondary_test_user_id,
        is_isolated_test_account=p.is_isolated_test_account,
        created_at=p.created_at,
    )


@app.get("/api/auth-profiles", response_model=list[AuthProfileOut])
def list_auth_profiles(db: Session = Depends(get_db)):
    return [_to_auth_out(p) for p in db.query(AuthProfile).order_by(AuthProfile.id.asc()).all()]


@app.post("/api/auth-profiles", response_model=AuthProfileOut)
def create_auth_profile(
    payload: AuthProfileCreate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("auth:write")),
):
    if db.query(AuthProfile).filter(AuthProfile.name == payload.name).first():
        raise HTTPException(status_code=400, detail="Auth profile name already exists.")
    prof = AuthProfile(
        name=payload.name,
        auth_type=payload.auth_type,
        header_name=payload.header_name,
        header_prefix=payload.header_prefix,
        encrypted_token=encrypt_secret(payload.token),
        encrypted_secondary_token=encrypt_secret(payload.secondary_token),
        oauth_token_url=payload.oauth_token_url,
        encrypted_client_id=encrypt_secret(payload.client_id),
        encrypted_client_secret=encrypt_secret(payload.client_secret),
        primary_test_user_id=payload.primary_test_user_id,
        secondary_test_user_id=payload.secondary_test_user_id,
        is_isolated_test_account=payload.is_isolated_test_account,
    )
    db.add(prof)
    db.flush()
    _log_audit(db, actor, "create_auth_profile", "auth_profile", str(prof.id), {"name": prof.name, "auth_type": prof.auth_type})
    db.commit()
    db.refresh(prof)
    return _to_auth_out(prof)


# ---------- Collection & OpenAPI Import (FR-001, FR-002) ----------
def _persist_import(
    db: Session,
    actor: ActorContext,
    source_type: str,
    parsed: dict[str, Any],
    project_name: str,
    release_version: str,
) -> CollectionImport:
    imp = CollectionImport(
        project_name=project_name,
        release_version=release_version,
        source_type=source_type,
        source_name=parsed["source_name"],
        format_version=parsed["format_version"],
        total_endpoints=len(parsed["endpoints"]),
        collection_variables=parsed["collection_variables"],
        warnings=parsed["warnings"],
        imported_by=actor.username,
    )
    db.add(imp)
    db.flush()

    for ep in parsed["endpoints"]:
        db.add(ApiEndpoint(
            endpoint_code=f"EP-{uuid.uuid4().hex[:6].upper()}",
            import_id=imp.id,
            project_name=project_name,
            release_version=release_version,
            **ep,
        ))
    db.flush()

    # Auto-compare latest Postman vs latest OpenAPI if both exist
    pm_imp = db.query(CollectionImport).filter(CollectionImport.source_type == "postman").order_by(CollectionImport.id.desc()).first()
    oa_imp = db.query(CollectionImport).filter(CollectionImport.source_type == "openapi").order_by(CollectionImport.id.desc()).first()
    if pm_imp and oa_imp:
        pm_eps = [
            {"method": e.method, "path_template": e.path_template, "api_name": e.api_name, "auth_type": e.auth_type, "query_params": e.query_params}
            for e in pm_imp.endpoints
        ]
        oa_eps = [
            {"method": e.method, "path_template": e.path_template, "api_name": e.api_name, "auth_type": e.auth_type, "query_params": e.query_params}
            for e in oa_imp.endpoints
        ]
        comp = compare_postman_and_openapi(pm_eps, oa_eps)
        imp.doc_comparison = comp
        matched_keys = {(m["method"], m["path"]) for m in comp["matched"]}
        for e in pm_imp.endpoints:
            e.doc_status = "Matched" if (e.method, e.path_template) in matched_keys else "Missing in OpenAPI"
        for e in oa_imp.endpoints:
            e.doc_status = "Matched" if (e.method, e.path_template) in matched_keys else "Missing in Postman"

    _log_audit(db, actor, f"import_{source_type}", "collection_import", str(imp.id), {"source_name": imp.source_name, "total_endpoints": imp.total_endpoints})
    db.commit()
    db.refresh(imp)
    return imp


@app.post("/api/imports/postman", response_model=CollectionImportOut)
async def import_postman(
    file: UploadFile = File(...),
    project_name: str = Form("DigiPay Core"),
    release_version: str = Form("v1.0.0"),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("import:write")),
):
    raw = await file.read()
    try:
        parsed = parse_postman_collection(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_import(db, actor, "postman", parsed, project_name, release_version)


@app.post("/api/imports/openapi", response_model=CollectionImportOut)
async def import_openapi(
    file: UploadFile = File(...),
    project_name: str = Form("DigiPay Core"),
    release_version: str = Form("v1.0.0"),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("import:write")),
):
    raw = await file.read()
    try:
        parsed = parse_openapi_spec(raw, file.filename or "openapi.yaml")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_import(db, actor, "openapi", parsed, project_name, release_version)


@app.post("/api/imports/load-sample")
def load_digipay_sample(
    project_name: str = Query("DigiPay Core"),
    release_version: str = Query("v1.0.0"),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("import:write")),
):
    samples_dir = Path(__file__).resolve().parent.parent.parent / "samples"
    pm_path = samples_dir / "digipay_user_onboarding.postman_collection.json"
    oa_path = samples_dir / "digipay_user_onboarding.openapi.yaml"
    if not pm_path.exists() or not oa_path.exists():
        raise HTTPException(status_code=404, detail="Sample DigiPay fixtures not found in samples/ directory.")

    pm_parsed = parse_postman_collection(pm_path.read_bytes())
    oa_parsed = parse_openapi_spec(oa_path.read_bytes(), oa_path.name)
    pm_imp = _persist_import(db, actor, "postman", pm_parsed, project_name, release_version)
    oa_imp = _persist_import(db, actor, "openapi", oa_parsed, project_name, release_version)
    return {
        "postman_import_id": pm_imp.id,
        "openapi_import_id": oa_imp.id,
        "postman_endpoints": pm_imp.total_endpoints,
        "openapi_endpoints": oa_imp.total_endpoints,
        "doc_comparison": oa_imp.doc_comparison,
    }


@app.get("/api/imports", response_model=list[CollectionImportOut])
def list_imports(db: Session = Depends(get_db)):
    return db.query(CollectionImport).order_by(CollectionImport.id.desc()).all()


@app.get("/api/imports/compare")
def compare_latest_docs(db: Session = Depends(get_db)):
    pm_imp = db.query(CollectionImport).filter(CollectionImport.source_type == "postman").order_by(CollectionImport.id.desc()).first()
    oa_imp = db.query(CollectionImport).filter(CollectionImport.source_type == "openapi").order_by(CollectionImport.id.desc()).first()
    if not pm_imp or not oa_imp:
        return {"ready": False, "message": "Import both a Postman collection and an OpenAPI specification to compare."}
    pm_eps = [
        {"method": e.method, "path_template": e.path_template, "api_name": e.api_name, "auth_type": e.auth_type, "query_params": e.query_params}
        for e in pm_imp.endpoints
    ]
    oa_eps = [
        {"method": e.method, "path_template": e.path_template, "api_name": e.api_name, "auth_type": e.auth_type, "query_params": e.query_params}
        for e in oa_imp.endpoints
    ]
    return {
        "ready": True,
        "postman_source": pm_imp.source_name,
        "openapi_source": oa_imp.source_name,
        **compare_postman_and_openapi(pm_eps, oa_eps),
    }


# ---------- Endpoints Discovery (FR-003) ----------
@app.get("/api/endpoints", response_model=list[EndpointOut])
def list_endpoints(
    module_id: str | None = None,
    method: str | None = None,
    security_status: str | None = None,
    source_type: str | None = None,
    search: str | None = None,
    db: Session = Depends(get_db),
):
    q = db.query(ApiEndpoint)
    if module_id:
        q = q.filter(ApiEndpoint.module_id == module_id)
    if method:
        q = q.filter(ApiEndpoint.method == method.upper())
    if security_status:
        q = q.filter(ApiEndpoint.security_status == security_status)
    if source_type:
        q = q.join(CollectionImport).filter(CollectionImport.source_type == source_type)
    results = q.order_by(ApiEndpoint.id.desc()).all()
    if search:
        s = search.lower()
        results = [e for e in results if s in e.api_name.lower() or s in e.path_template.lower() or s in e.module_name.lower()]
    return results


# ---------- Security Test Cases (FR-005) ----------
@app.post("/api/test-cases/generate", response_model=list[SecurityTestCaseOut])
def generate_test_cases(
    payload: TestCaseGenerateRequest,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("testcase:generate")),
):
    q = db.query(ApiEndpoint)
    if payload.endpoint_ids:
        q = q.filter(ApiEndpoint.id.in_(payload.endpoint_ids))
    elif payload.module_id:
        q = q.filter(ApiEndpoint.module_id == payload.module_id)

    endpoints = q.all()
    if not endpoints:
        raise HTTPException(status_code=404, detail="No matching endpoints found for test case generation.")

    created: list[SecurityTestCase] = []
    for ep in endpoints:
        scenarios = generate_test_cases_for_endpoint(ep, payload.include_owasp_categories)
        existing_keys = {(tc.check_key, tc.security_category) for tc in ep.test_cases}
        for sc in scenarios:
            if (sc["check_key"], sc["security_category"]) in existing_keys:
                continue
            tc = SecurityTestCase(
                test_case_code=f"TC-{uuid.uuid4().hex[:6].upper()}",
                endpoint_id=ep.id,
                api_name=ep.api_name,
                security_category=sc["security_category"],
                test_scenario=sc["test_scenario"],
                preconditions=sc["preconditions"],
                test_steps=sc["test_steps"],
                required_test_data=sc["required_test_data"],
                expected_result=sc["expected_result"],
                risk_level=sc["risk_level"],
                check_key=sc["check_key"],
                generation_source=sc["generation_source"],
                is_approved=True,
                is_executed=False,
                is_verified=False,
                execution_status="Generated",
            )
            db.add(tc)
            created.append(tc)

    _log_audit(db, actor, "generate_test_cases", "security_test_case", str(len(created)), {"endpoints": len(endpoints)})
    db.commit()
    for tc in created:
        db.refresh(tc)
    return created


@app.get("/api/test-cases", response_model=list[SecurityTestCaseOut])
def list_test_cases(
    endpoint_id: int | None = None,
    execution_status: str | None = None,
    db: Session = Depends(get_db),
):
    q = db.query(SecurityTestCase)
    if endpoint_id:
        q = q.filter(SecurityTestCase.endpoint_id == endpoint_id)
    if execution_status:
        q = q.filter(SecurityTestCase.execution_status == execution_status)
    return q.order_by(SecurityTestCase.id.desc()).all()


@app.patch("/api/test-cases/{tc_id}", response_model=SecurityTestCaseOut)
def update_test_case(
    tc_id: int,
    payload: TestCaseUpdateRequest,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("testcase:generate")),
):
    tc = db.query(SecurityTestCase).filter(SecurityTestCase.id == tc_id).first()
    if not tc:
        raise HTTPException(status_code=404, detail="Test case not found.")
    if payload.is_approved is not None:
        tc.is_approved = payload.is_approved
    if payload.is_verified is not None:
        tc.is_verified = payload.is_verified
    if payload.remarks is not None:
        tc.remarks = payload.remarks
    _log_audit(db, actor, "update_test_case", "security_test_case", str(tc.id), payload.model_dump(exclude_none=True))
    db.commit()
    db.refresh(tc)
    return tc


# ---------- Security Scans (FR-006, Section 9) ----------
def _run_scan_background(scan_id: int):
    db = SessionLocal()
    try:
        scan = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if not scan:
            return
        env = db.query(EnvironmentConfig).filter(EnvironmentConfig.id == scan.environment_id).first()
        auth = db.query(AuthProfile).filter(AuthProfile.id == scan.auth_profile_id).first() if scan.auth_profile_id else None
        q = db.query(ApiEndpoint)
        if scan.module_filter:
            q = q.filter(ApiEndpoint.module_id == scan.module_filter)
        endpoints = q.all()
        run_security_scan(db, scan, env, auth, endpoints)
    finally:
        db.close()


@app.post("/api/scans", response_model=ScanJobOut)
def launch_scan(
    payload: ScanLaunchRequest,
    sync: bool = Query(default=False),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("scan:run")),
):
    env = db.query(EnvironmentConfig).filter(EnvironmentConfig.id == payload.environment_id).first()
    if not env:
        raise HTTPException(status_code=404, detail="Target environment not found.")
    if not env.is_authorized:
        raise HTTPException(status_code=403, detail=f"Environment '{env.name}' is not authorized for scanning.")
    if env.is_production and not env.prod_approved:
        raise HTTPException(
            status_code=403,
            detail="Production scanning blocked by safety control (Section 9.2): explicit QA Lead approval required.",
        )

    auth = None
    if payload.auth_profile_id:
        auth = db.query(AuthProfile).filter(AuthProfile.id == payload.auth_profile_id).first()
        if not auth:
            raise HTTPException(status_code=404, detail="Auth profile not found.")

    ep_q = db.query(ApiEndpoint)
    if payload.endpoint_ids:
        ep_q = ep_q.filter(ApiEndpoint.id.in_(payload.endpoint_ids))
    elif payload.module_filter:
        ep_q = ep_q.filter(ApiEndpoint.module_id == payload.module_filter)
    endpoints = ep_q.all()
    if not endpoints:
        raise HTTPException(status_code=400, detail="No API endpoints available to scan.")

    # Auto-generate test cases if none exist yet for target endpoints
    for ep in endpoints:
        if not ep.test_cases:
            for sc in generate_test_cases_for_endpoint(ep):
                db.add(SecurityTestCase(
                    test_case_code=f"TC-{uuid.uuid4().hex[:6].upper()}",
                    endpoint_id=ep.id,
                    api_name=ep.api_name,
                    security_category=sc["security_category"],
                    test_scenario=sc["test_scenario"],
                    preconditions=sc["preconditions"],
                    test_steps=sc["test_steps"],
                    required_test_data=sc["required_test_data"],
                    expected_result=sc["expected_result"],
                    risk_level=sc["risk_level"],
                    check_key=sc["check_key"],
                    generation_source=sc["generation_source"],
                    is_approved=True,
                ))
    db.flush()

    scan = ScanJob(
        scan_code=f"SCAN-{uuid.uuid4().hex[:6].upper()}",
        project_name=payload.project_name,
        release_version=payload.release_version,
        module_filter=payload.module_filter,
        environment_id=env.id,
        auth_profile_id=auth.id if auth else None,
        scan_mode=payload.scan_mode,
        status="Queued",
        approved_by=actor.username,
        started_by=actor.username,
        zap_used=payload.use_zap,
    )
    db.add(scan)
    db.flush()
    _log_audit(db, actor, "launch_scan", "scan_job", scan.scan_code, {"environment": env.name, "mode": payload.scan_mode})
    db.commit()
    db.refresh(scan)

    if sync:
        run_security_scan(db, scan, env, auth, endpoints)
        db.refresh(scan)
    else:
        t = threading.Thread(target=_run_scan_background, args=(scan.id,), daemon=True)
        t.start()
    return scan


@app.get("/api/scans", response_model=list[ScanJobOut])
def list_scans(db: Session = Depends(get_db)):
    return db.query(ScanJob).order_by(ScanJob.id.desc()).all()


@app.get("/api/scans/{scan_id}", response_model=ScanJobOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    return scan


@app.post("/api/scans/{scan_id}/cancel", response_model=ScanJobOut)
def cancel_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("scan:cancel")),
):
    scan = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    scan.cancel_requested = True
    if scan.status == "Queued":
        scan.status = "Cancelled"
    _log_audit(db, actor, "cancel_scan", "scan_job", scan.scan_code)
    db.commit()
    db.refresh(scan)
    return scan


# ---------- Findings & Retesting (FR-007, FR-008, FR-011) ----------
@app.get("/api/findings", response_model=list[FindingOut])
def list_findings(
    severity: str | None = None,
    module_id: str | None = None,
    validation_status: str | None = None,
    lifecycle_status: str | None = None,
    db: Session = Depends(get_db),
):
    q = db.query(VulnerabilityFinding)
    if severity:
        q = q.filter(VulnerabilityFinding.severity == severity)
    if module_id:
        q = q.filter(VulnerabilityFinding.module_id == module_id)
    if validation_status:
        q = q.filter(VulnerabilityFinding.validation_status == validation_status)
    if lifecycle_status:
        q = q.filter(VulnerabilityFinding.lifecycle_status == lifecycle_status)
    return q.order_by(VulnerabilityFinding.id.desc()).all()


@app.patch("/api/findings/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: int,
    payload: FindingValidationUpdate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(get_actor),
):
    finding = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    if payload.validation_status is not None:
        require_permission("finding:validate")(x_digipay_user=actor.username, x_digipay_role=actor.role)
        finding.validation_status = payload.validation_status
        if payload.validation_status == "False Positive":
            finding.lifecycle_status = "Closed"
            # Recalculate endpoint security status
            remaining = [
                f for f in finding.endpoint.findings
                if f.id != finding.id and f.validation_status != "False Positive" and f.lifecycle_status not in ("Retest Passed", "Closed")
            ]
            if not remaining:
                finding.endpoint.security_status = "Passed"

    if payload.lifecycle_status is not None:
        require_permission("finding:lifecycle")(x_digipay_user=actor.username, x_digipay_role=actor.role)
        finding.lifecycle_status = payload.lifecycle_status

    if payload.severity is not None:
        require_permission("finding:validate")(x_digipay_user=actor.username, x_digipay_role=actor.role)
        finding.severity = payload.severity

    _log_audit(db, actor, "update_finding", "vulnerability_finding", finding.vuln_code, payload.model_dump(exclude_none=True))
    db.commit()
    db.refresh(finding)
    return finding


@app.post("/api/findings/{finding_id}/retest", response_model=RetestHistoryOut)
def trigger_retest(
    finding_id: int,
    payload: RetestRequest,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("retest:run")),
):
    finding = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    env = db.query(EnvironmentConfig).filter(EnvironmentConfig.id == payload.environment_id).first()
    if not env:
        raise HTTPException(status_code=404, detail="Environment not found.")
    if not env.is_authorized or (env.is_production and not env.prod_approved):
        raise HTTPException(status_code=403, detail="Environment not authorized for retesting.")
    auth = db.query(AuthProfile).filter(AuthProfile.id == payload.auth_profile_id).first() if payload.auth_profile_id else None

    history = retest_vulnerability(db, finding, env, auth, actor.username)
    _log_audit(db, actor, "retest_finding", "vulnerability_finding", finding.vuln_code, {"passed": history.passed, "new_status": history.new_status})
    db.commit()
    db.refresh(history)
    return history


# ---------- Dashboard (FR-009) ----------
@app.get("/api/dashboard")
def get_dashboard(
    project_name: str | None = None,
    release_version: str | None = None,
    module_id: str | None = None,
    from_date: str | None = None,
    db: Session = Depends(get_db),
):
    ep_q = db.query(ApiEndpoint)
    f_q = db.query(VulnerabilityFinding)
    if project_name:
        ep_q = ep_q.filter(ApiEndpoint.project_name == project_name)
        f_q = f_q.filter(VulnerabilityFinding.project_name == project_name)
    if release_version:
        ep_q = ep_q.filter(ApiEndpoint.release_version == release_version)
        f_q = f_q.filter(VulnerabilityFinding.release_version == release_version)
    if module_id:
        ep_q = ep_q.filter(ApiEndpoint.module_id == module_id)
        f_q = f_q.filter(VulnerabilityFinding.module_id == module_id)
    if from_date:
        try:
            dt = datetime.fromisoformat(from_date)
            ep_q = ep_q.filter(ApiEndpoint.created_at >= dt)
            f_q = f_q.filter(VulnerabilityFinding.created_at >= dt)
        except ValueError:
            pass

    endpoints = ep_q.all()
    ep_ids = [e.id for e in endpoints]
    test_cases = db.query(SecurityTestCase).filter(SecurityTestCase.endpoint_id.in_(ep_ids)).all() if ep_ids else []
    findings = f_q.all()
    active_findings = [f for f in findings if f.validation_status != "False Positive"]

    module_coverage = []
    for mod_id, mod_name, _ in DIGIPAY_MODULES:
        mod_eps = [e for e in endpoints if e.module_id == mod_id]
        mod_tested = [e for e in mod_eps if e.scan_status == "Completed"]
        mod_findings = [f for f in active_findings if f.module_id == mod_id and f.lifecycle_status not in ("Retest Passed", "Closed")]
        module_coverage.append({
            "module_id": mod_id,
            "module_name": mod_name,
            "total_apis": len(mod_eps),
            "tested_apis": len(mod_tested),
            "open_findings": len(mod_findings),
            "coverage_pct": round((len(mod_tested) / len(mod_eps)) * 100, 1) if mod_eps else 0.0,
        })

    return {
        "total_apis_discovered": len(endpoints),
        "total_apis_tested": len([e for e in endpoints if e.scan_status == "Completed"]),
        "total_test_cases_generated": len(test_cases),
        "total_test_cases_executed": len([t for t in test_cases if t.is_executed]),
        "passed_test_cases": len([t for t in test_cases if t.execution_status == "Passed"]),
        "failed_test_cases": len([t for t in test_cases if t.execution_status == "Failed"]),
        "critical_vulnerabilities": len([f for f in active_findings if f.severity == "Critical"]),
        "high_vulnerabilities": len([f for f in active_findings if f.severity == "High"]),
        "medium_vulnerabilities": len([f for f in active_findings if f.severity == "Medium"]),
        "low_vulnerabilities": len([f for f in active_findings if f.severity == "Low"]),
        "pending_findings": len([f for f in active_findings if f.lifecycle_status not in ("Retest Passed", "Closed", "Risk Accepted")]),
        "resolved_findings": len([f for f in findings if f.lifecycle_status in ("Retest Passed", "Closed") or f.validation_status == "False Positive"]),
        "retest_passed": len([f for f in findings if f.lifecycle_status == "Retest Passed"]),
        "retest_failed": len([f for f in findings if f.lifecycle_status == "Retest Failed"]),
        "module_coverage": module_coverage,
    }


# ---------- Reports (FR-010) ----------
@app.get("/api/reports/export")
def export_report(
    fmt: str = Query("json", pattern="^(xlsx|csv|json|html)$"),
    project_name: str | None = None,
    release_version: str | None = None,
    module_id: str | None = None,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("report:export")),
):
    payload = build_report_payload(db, project_name, release_version, module_id)
    _log_audit(db, actor, "export_report", "report", fmt, {"project": project_name, "module": module_id})
    db.commit()

    if fmt == "json":
        return Response(
            content=export_json_report(payload),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="digipay_security_report.json"'},
        )
    if fmt == "csv":
        return Response(
            content=export_csv_report(payload),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="digipay_security_report.csv"'},
        )
    if fmt == "xlsx":
        return Response(
            content=export_excel_report(payload),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": 'attachment; filename="digipay_security_report.xlsx"'},
        )
    return Response(
        content=export_html_report(payload),
        media_type="text/html",
        headers={"Content-Disposition": 'attachment; filename="digipay_security_report.html"'},
    )


# ---------- Audit Logs (NFR-005) ----------
@app.get("/api/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(limit: int = 50, db: Session = Depends(get_db)):
    return db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()


# ---------- Serve React Portal on Root / SPA Fallback (Port 8082) ----------
FRONTEND_DIST_DIR = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
FRONTEND_ASSETS_DIR = FRONTEND_DIST_DIR / "assets"
if FRONTEND_ASSETS_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_ASSETS_DIR)), name="frontend-assets")


@app.get("/", include_in_schema=False)
def serve_portal_root():
    index_file = FRONTEND_DIST_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return HTMLResponse(
        "<h2>DigiPay API Security Agent API is running</h2>"
        "<p>Frontend build not found in <code>frontend/dist</code>. Run <code>npm run build</code> in <code>frontend/</code> "
        "or visit <a href='/docs'>/docs</a> for API documentation.</p>",
        status_code=200,
    )


@app.get("/{full_path:path}", include_in_schema=False)
def serve_portal_spa(full_path: str):
    if full_path.startswith("api/") or full_path in ("docs", "redoc", "openapi.json"):
        raise HTTPException(status_code=404, detail="Not Found")
    candidate = (FRONTEND_DIST_DIR / full_path).resolve()
    if FRONTEND_DIST_DIR.exists() and str(candidate).startswith(str(FRONTEND_DIST_DIR.resolve())) and candidate.is_file():
        return FileResponse(str(candidate))
    index_file = FRONTEND_DIST_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    raise HTTPException(status_code=404, detail="Not Found")
