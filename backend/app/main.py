import threading
import uuid
import ipaddress
import hashlib
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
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
    RecordedApi,
    RecordedApiPage,
    RecordedPage,
    RecordingSession,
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
    RecordedApiOut,
    RecordedPageOut,
    RecordedPageUpdate,
    RecordingCaptureInput,
    RecordingBrowserStatus,
    RecordingSessionScanRequest,
    RecordingSessionOut,
    RecordingSessionStart,
)
from .security_utils import (
    ActorContext,
    encrypt_secret,
    get_actor,
    mask_secret,
    mask_dict,
    require_permission,
)
from .services.ai_engine import generate_test_cases_for_endpoint
from .services.browser_recorder import _redact_url, browser_recording_manager
from .services.parsers import (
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
    export_test_cases_csv,
    export_test_cases_excel,
    export_test_cases_pdf,
    export_scan_pdf,
    export_scan_docx,
    export_findings_csv,
    export_findings_excel,
    export_findings_pdf,
)
from .services.scanner import retest_vulnerability, run_security_scan
from .services.zap_client import check_zap_health


Base.metadata.create_all(bind=engine)


def _ensure_collection_import_columns() -> None:
    """Add collection-version fields to databases created by earlier releases."""
    from sqlalchemy import text

    with engine.begin() as conn:
        existing = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(collection_imports)")).fetchall()
        } if settings.database_url.startswith("sqlite") else set()
        if not existing:
            return
        additions = {
            "sync_status": "VARCHAR(40) NOT NULL DEFAULT 'Imported'",
            "collection_key": "VARCHAR(200) NOT NULL DEFAULT ''",
            "collection_version_id": "VARCHAR(80) NOT NULL DEFAULT ''",
            "previous_import_id": "INTEGER",
            "change_summary": "JSON NOT NULL DEFAULT '{}'",
        }
        for column, ddl in additions.items():
            if column not in existing:
                conn.execute(text(f"ALTER TABLE collection_imports ADD COLUMN {column} {ddl}"))

        env_existing = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(environments)")).fetchall()
        } if settings.database_url.startswith("sqlite") else set()
        env_additions = {
            "variables": "JSON NOT NULL DEFAULT '{}'",
            "status": "VARCHAR(40) NOT NULL DEFAULT 'Not Tested'",
            "last_validation_at": "DATETIME",
        }
        for column, ddl in env_additions.items():
            if env_existing and column not in env_existing:
                conn.execute(text(f"ALTER TABLE environments ADD COLUMN {column} {ddl}"))

        scan_existing = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(scan_jobs)")).fetchall()
        } if settings.database_url.startswith("sqlite") else set()
        scan_additions = {
            "collection_filter": "INTEGER",
            "endpoint_ids": "JSON NOT NULL DEFAULT '[]'",
            "security_categories": "JSON NOT NULL DEFAULT '[]'",
            "approval_summary": "JSON NOT NULL DEFAULT '{}'",
            "recording_session_id": "INTEGER",
        }
        for column, ddl in scan_additions.items():
            if scan_existing and column not in scan_existing:
                conn.execute(text(f"ALTER TABLE scan_jobs ADD COLUMN {column} {ddl}"))

        recording_existing = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(recording_sessions)")).fetchall()
        } if settings.database_url.startswith("sqlite") else set()
        recording_additions = {
            "environment_id": "INTEGER",
        }
        for column, ddl in recording_additions.items():
            if recording_existing and column not in recording_existing:
                conn.execute(text(f"ALTER TABLE recording_sessions ADD COLUMN {column} {ddl}"))

        tc_existing = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(security_test_cases)")).fetchall()
        } if settings.database_url.startswith("sqlite") else set()
        tc_additions = {
            "verification_status": "VARCHAR(40) NOT NULL DEFAULT 'AI Generated'",
            "verified_by": "VARCHAR(120)",
            "verified_at": "DATETIME",
            "verification_method": "VARCHAR(160) NOT NULL DEFAULT ''",
            "verification_remarks": "TEXT NOT NULL DEFAULT ''",
            "ai_confidence": "FLOAT",
        }
        for column, ddl in tc_additions.items():
            if tc_existing and column not in tc_existing:
                conn.execute(text(f"ALTER TABLE security_test_cases ADD COLUMN {column} {ddl}"))


_ensure_collection_import_columns()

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


@app.get("/api/auth-mappings")
def list_auth_mappings(
    collection_id: int | None = None,
    module_id: str | None = None,
    db: Session = Depends(get_db),
):
    q = db.query(ApiEndpoint)
    if collection_id:
        q = q.join(CollectionImport).filter(CollectionImport.id == collection_id)
    if module_id:
        q = q.filter(ApiEndpoint.module_id == module_id)

    profiles = db.query(AuthProfile).all()
    mapped_profiles = {
        str(p.auth_type).strip().lower(): p
        for p in profiles
    }
    mappings = []
    for ep in q.order_by(ApiEndpoint.id.desc()).all():
        ep_auth = str(ep.auth_type).strip()
        ep_auth_key = ep_auth.lower().replace("  ", " ")
        profile = mapped_profiles.get(ep_auth_key)
        if ep_auth_key in ("bearer", "jwt"):
            profile = profile or mapped_profiles.get("bearer") or mapped_profiles.get("jwt")

        haystack = f"{ep.api_name} {ep.path_template}".lower()
        if ep_auth.lower() in ("none", "", "noauth", "public"):
            required = "No"
            recommendation = "Public access may be required; verify this is intentional."
        elif ep_auth.lower() in ("unknown", "unspecified"):
            required = "Unknown"
            recommendation = "Confirm authentication explicitly with API documentation or a controlled behavior test."
        else:
            required = "Yes"
            if any(word in haystack for word in ("transfer", "payout", "payment", "wallet", "balance")):
                recommendation = "Authentication and authorization required, including ownership validation."
            elif any(word in haystack for word in ("profile", "user", "account", "transaction", "history")):
                recommendation = "Authentication required; validate object-level and user ownership access."
            elif "kyc" in haystack or "document" in haystack:
                recommendation = "Authentication and access restrictions required."
            else:
                recommendation = "Configure authentication and validate access before scanning."

        mappings.append({
            "endpoint_id": ep.id,
            "collection_id": ep.import_id,
            "collection": ep.collection_import.source_name,
            "module": ep.module_name,
            "api_name": ep.api_name,
            "endpoint": ep.path_template,
            "authentication_type": ep_auth,
            "authentication_required": required,
            "configuration_status": "Configured" if profile and profile.encrypted_token else "Not Configured",
            "recommendation": recommendation,
            "validation_status": "Not Tested",
            "source": "Explicitly/Postman/OpenAPI" if ep_auth.lower() not in ("none", "") else "Not explicitly defined",
        })
    return mappings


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
    import_mode: str = "update",
) -> CollectionImport:
    collection_key = f"{source_type}:{project_name.strip().lower()}:{parsed['source_name'].strip().lower()}"
    if import_mode == "separate":
        collection_key = f"{collection_key}:new:{uuid.uuid4().hex}"
    previous = (
        db.query(CollectionImport)
        .filter(CollectionImport.collection_key == collection_key)
        .order_by(CollectionImport.id.desc())
        .first()
    )
    change_summary: dict[str, Any] = {
        "added": [],
        "removed": [],
        "modified": [],
        "parameter_changes": [],
        "auth_changes": [],
    }
    if previous:
        old_by_key = {(ep.method, ep.path_template): ep for ep in previous.endpoints}
        new_by_key = {(ep["method"], ep["path_template"]): ep for ep in parsed["endpoints"]}
        for key in sorted(new_by_key.keys() - old_by_key.keys()):
            change_summary["added"].append({"method": key[0], "path": key[1], "api_name": new_by_key[key]["api_name"]})
        for key in sorted(old_by_key.keys() - new_by_key.keys()):
            change_summary["removed"].append({"method": key[0], "path": key[1], "api_name": old_by_key[key].api_name})
        for key in sorted(old_by_key.keys() & new_by_key.keys()):
            old, new = old_by_key[key], new_by_key[key]
            modifications = []
            if old.api_name != new["api_name"]:
                modifications.append("API name")
            if old.auth_type != new["auth_type"]:
                change_summary["auth_changes"].append({
                    "method": key[0],
                    "path": key[1],
                    "before": old.auth_type,
                    "after": new["auth_type"],
                })
            if old.query_params != new["query_params"] or old.path_params != new["path_params"]:
                change_summary["parameter_changes"].append({"method": key[0], "path": key[1]})
            if old.request_body != new["request_body"] or old.response_schemas != new["response_schemas"]:
                modifications.append("Request/response structure")
            if modifications:
                change_summary["modified"].append({"method": key[0], "path": key[1], "changes": modifications})

    imp = CollectionImport(
        project_name=project_name,
        release_version=release_version,
        source_type=source_type,
        source_name=parsed["source_name"],
        format_version=parsed["format_version"],
        total_endpoints=len(parsed["endpoints"]),
        collection_variables=parsed["collection_variables"],
        warnings=parsed["warnings"],
        sync_status="Processing",
        collection_key=collection_key,
        collection_version_id=f"{source_type.upper()}-{uuid.uuid4().hex[:12].upper()}",
        previous_import_id=previous.id if previous else None,
        change_summary=change_summary,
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

    imp.sync_status = "Partially Synchronized" if parsed["warnings"] or imp.doc_comparison.get("inconsistency_count") else "Synchronized"

    _log_audit(db, actor, f"import_{source_type}", "collection_import", str(imp.id), {"source_name": imp.source_name, "total_endpoints": imp.total_endpoints})
    db.commit()
    db.refresh(imp)
    return imp


@app.post("/api/imports/postman", response_model=CollectionImportOut)
async def import_postman(
    file: UploadFile = File(...),
    project_name: str = Form("DigiPay Core"),
    release_version: str = Form("v1.0.0"),
    import_mode: str = Form("update"),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("import:write")),
):
    raw = await file.read()
    try:
        parsed = parse_postman_collection(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_import(db, actor, "postman", parsed, project_name, release_version, import_mode)


@app.post("/api/imports/openapi", response_model=CollectionImportOut)
async def import_openapi(
    file: UploadFile = File(...),
    project_name: str = Form("DigiPay Core"),
    release_version: str = Form("v1.0.0"),
    import_mode: str = Form("update"),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("import:write")),
):
    raw = await file.read()
    try:
        parsed = parse_openapi_spec(raw, file.filename or "openapi.yaml")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_import(db, actor, "openapi", parsed, project_name, release_version, import_mode)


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
    auth_type: str | None = None,
    scan_status: str | None = None,
    import_id: int | None = None,
    source_type: str | None = None,
    search: str | None = None,
    db: Session = Depends(get_db),
):
    q = db.query(ApiEndpoint)
    if import_id:
        q = q.filter(ApiEndpoint.import_id == import_id)
    if module_id:
        q = q.filter(ApiEndpoint.module_id == module_id)
    if method:
        q = q.filter(ApiEndpoint.method == method.upper())
    if security_status:
        q = q.filter(ApiEndpoint.security_status == security_status)
    if auth_type:
        q = q.filter(ApiEndpoint.auth_type == auth_type)
    if scan_status:
        q = q.filter(ApiEndpoint.scan_status == scan_status)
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
    elif payload.collection_id:
        q = q.filter(ApiEndpoint.import_id == payload.collection_id)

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
                verification_status="AI Generated",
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
    collection_id: int | None = None,
    module_id: str | None = None,
    security_category: str | None = None,
    verification_status: str | None = None,
    risk_level: str | None = None,
    generation_date: str | None = None,
    db: Session = Depends(get_db),
):
    q = db.query(SecurityTestCase)
    if endpoint_id:
        q = q.filter(SecurityTestCase.endpoint_id == endpoint_id)
    if execution_status:
        q = q.filter(SecurityTestCase.execution_status == execution_status)
    if security_category:
        q = q.filter(SecurityTestCase.security_category == security_category)
    if verification_status:
        q = q.filter(SecurityTestCase.verification_status == verification_status)
    if risk_level:
        q = q.filter(SecurityTestCase.risk_level == risk_level)
    if module_id:
        q = q.join(ApiEndpoint).filter(ApiEndpoint.module_id == module_id)
    if collection_id:
        q = q.join(ApiEndpoint).filter(ApiEndpoint.import_id == collection_id)
    if generation_date:
        try:
            dt = datetime.fromisoformat(generation_date)
            q = q.filter(SecurityTestCase.created_at >= dt)
        except ValueError:
            pass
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
        if payload.is_approved:
            tc.verification_status = "Approved"
    if payload.is_verified is not None:
        tc.is_verified = payload.is_verified
        if payload.is_verified:
            tc.verification_status = "Verified"
            tc.verified_by = actor.username
            tc.verified_at = datetime.now(timezone.utc)
            tc.verification_method = payload.verification_method or "QA review"
            tc.verification_remarks = payload.verification_remarks or payload.remarks or ""
        elif payload.verification_status is None:
            tc.verification_status = "QA Reviewed"
    if payload.verification_status is not None:
        allowed = {"AI Generated", "Pending Review", "QA Reviewed", "Verified", "Approved", "Executed", "Passed", "Failed", "Not Applicable"}
        if payload.verification_status not in allowed:
            raise HTTPException(status_code=400, detail="Invalid verification status.")
        tc.verification_status = payload.verification_status
    if payload.verification_method is not None:
        tc.verification_method = payload.verification_method
    if payload.verification_remarks is not None:
        tc.verification_remarks = payload.verification_remarks
    if payload.ai_confidence is not None:
        tc.ai_confidence = payload.ai_confidence
    if payload.remarks is not None:
        tc.remarks = payload.remarks
    _log_audit(db, actor, "update_test_case", "security_test_case", str(tc.id), payload.model_dump(exclude_none=True))
    db.commit()
    db.refresh(tc)
    return tc


@app.get("/api/test-cases/export")
def export_test_cases(
    fmt: str = Query("xlsx", pattern="^(xlsx|csv|pdf)$"),
    collection_id: int | None = None,
    module_id: str | None = None,
    security_category: str | None = None,
    verification_status: str | None = None,
    risk_level: str | None = None,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("report:export")),
):
    q = db.query(SecurityTestCase)
    if security_category:
        q = q.filter(SecurityTestCase.security_category == security_category)
    if verification_status:
        q = q.filter(SecurityTestCase.verification_status == verification_status)
    if risk_level:
        q = q.filter(SecurityTestCase.risk_level == risk_level)
    if module_id:
        q = q.join(ApiEndpoint).filter(ApiEndpoint.module_id == module_id)
    if collection_id:
        q = q.join(ApiEndpoint).filter(ApiEndpoint.import_id == collection_id)
    test_cases = q.order_by(SecurityTestCase.id.desc()).all()
    _log_audit(db, actor, "export_test_cases", "security_test_cases", fmt, {
        "count": len(test_cases),
        "collection_id": collection_id,
        "module_id": module_id,
    })
    db.commit()
    if fmt == "csv":
        content = export_test_cases_csv(test_cases)
        media_type = "text/csv"
    elif fmt == "pdf":
        content = export_test_cases_pdf(test_cases)
        media_type = "application/pdf"
    else:
        content = export_test_cases_excel(test_cases)
        media_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="digipay_security_test_cases.{fmt}"'},
    )


# ---------- Web Application Recording (CR-09) ----------
def _validate_recording_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Application URL must be a valid HTTP or HTTPS URL.")
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="Application URL must not contain embedded credentials.")
    host = parsed.hostname.lower()
    if host == "localhost" or host.endswith(".localhost"):
        raise HTTPException(status_code=400, detail="Localhost recording is not permitted.")
    try:
        resolved_addresses = {
            ipaddress.ip_address(item[4][0])
            for item in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        }
    except (socket.gaierror, OSError) as exc:
        raise HTTPException(status_code=400, detail="Application hostname could not be resolved.") from exc
    if not resolved_addresses:
        raise HTTPException(status_code=400, detail="Application hostname did not resolve to an address.")
    if any(
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
        for address in resolved_addresses
    ):
        raise HTTPException(status_code=400, detail="Private or internal network targets are not permitted.")
    if host in ("169.254.169.254", "metadata.google.internal"):
        raise HTTPException(status_code=400, detail="Cloud metadata endpoints are prohibited.")
    return raw_url


def _recording_session_out(session: RecordingSession) -> dict[str, Any]:
    return {
        "id": session.id,
        "recording_code": session.recording_code,
        "application_name": session.application_name,
        "target_url": session.target_url,
        "environment": session.environment,
        "status": session.status,
        "started_by": session.started_by,
        "stopped_by": session.stopped_by,
        "started_at": session.started_at,
        "stopped_at": session.stopped_at,
        "consent_confirmed": session.consent_confirmed,
        "authorized_scope_confirmed": session.authorized_scope_confirmed,
        "errors": session.errors,
        "capture_limitations": session.capture_limitations,
        "environment_id": session.environment_id,
        "collection_import_id": session.collection_import_id,
        "created_at": session.created_at,
        "pages_count": len(session.pages),
        "apis_count": len(session.apis),
    }


@app.post("/api/recording-sessions", response_model=RecordingSessionOut)
def start_recording_session(
    payload: RecordingSessionStart,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("record:write")),
):
    if not payload.consent_confirmed or not payload.authorized_scope_confirmed:
        raise HTTPException(status_code=403, detail="Recording requires consent and authorized-scope confirmation.")
    if payload.environment not in ("Development", "QA", "UAT", "PROD"):
        raise HTTPException(status_code=400, detail="Environment must be Development, QA, UAT, or PROD.")
    target_url = _validate_recording_url(payload.application_url)
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    env = db.query(EnvironmentConfig).filter(
        EnvironmentConfig.base_url == origin,
        EnvironmentConfig.env_type == payload.environment,
    ).first()
    if env and payload.environment == "PROD" and not env.is_production:
        env.is_production = True
        env.prod_approved = False
    if not env:
        env = EnvironmentConfig(
            name=f"{payload.application_name or parsed.hostname or 'Web Application'} {payload.environment} Recording",
            base_url=origin,
            env_type=payload.environment,
            is_authorized=True,
            is_production=payload.environment == "PROD",
            rate_limit_rps=5,
            max_concurrency=2,
            max_requests_per_scan=100,
            request_timeout_sec=10.0,
            excluded_patterns=["/payout/execute", "/transfer/confirm"],
        )
        db.add(env)
        db.flush()

    recording_code = f"REC-{uuid.uuid4().hex[:10].upper()}"
    imp = CollectionImport(
        project_name=payload.application_name or parsed.hostname or "Web Application",
        release_version="Recorded",
        source_type="browser",
        source_name=f"Browser Recording {recording_code}",
        format_version="CR-09",
        total_endpoints=0,
        collection_variables={},
        warnings=[],
        sync_status="Recording",
        collection_key=f"browser:{recording_code.lower()}",
        collection_version_id=f"REC-{uuid.uuid4().hex[:12].upper()}",
        imported_by=actor.username,
    )
    db.add(imp)
    db.flush()
    session = RecordingSession(
        recording_code=recording_code,
        application_name=payload.application_name or parsed.hostname or "Web Application",
        target_url=_redact_url(target_url),
        environment=payload.environment,
        status="Recording",
        started_by=actor.username,
        consent_confirmed=True,
        authorized_scope_confirmed=True,
        environment_id=env.id,
        collection_import_id=imp.id,
    )
    db.add(session)
    db.flush()
    _log_audit(db, actor, "start_recording", "recording_session", session.recording_code, {
        "target_url": target_url,
        "environment": payload.environment,
    })
    db.commit()
    db.refresh(session)
    browser_recording_manager.start(
        session.id,
        target_url,
        settings.recording_capture_base_url,
        actor.username,
        actor.role,
    )
    return _recording_session_out(session)


@app.get("/api/recording-sessions", response_model=list[RecordingSessionOut])
def list_recording_sessions(db: Session = Depends(get_db)):
    sessions = db.query(RecordingSession).order_by(RecordingSession.id.desc()).all()
    return [_recording_session_out(session) for session in sessions]


@app.get("/api/recording-sessions/{session_id}", response_model=RecordingSessionOut)
def get_recording_session(session_id: int, db: Session = Depends(get_db)):
    session = db.query(RecordingSession).filter(RecordingSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Recording session not found.")
    return _recording_session_out(session)


@app.patch("/api/recording-sessions/{session_id}/browser-status")
def update_recording_browser_status(
    session_id: int,
    payload: RecordingBrowserStatus,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("record:write")),
):
    session = db.query(RecordingSession).filter(RecordingSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Recording session not found.")
    if payload.status not in ("Recording", "Failed"):
        raise HTTPException(status_code=400, detail="Browser status must be Recording or Failed.")
    session.status = payload.status
    if payload.status == "Failed":
        session.stopped_at = datetime.now(timezone.utc)
    session.errors = list(dict.fromkeys([*session.errors, *payload.errors]))
    session.capture_limitations = list(dict.fromkeys([
        *session.capture_limitations,
        *payload.capture_limitations,
    ]))
    _log_audit(db, actor, "browser_recording_status", "recording_session", session.recording_code, {
        "status": payload.status,
        "errors": payload.errors,
    })
    db.commit()
    db.refresh(session)
    return _recording_session_out(session)


@app.post("/api/recording-sessions/{session_id}/capture")
def capture_recording_data(
    session_id: int,
    payload: RecordingCaptureInput,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("record:write")),
):
    session = db.query(RecordingSession).filter(RecordingSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Recording session not found.")
    if session.status != "Recording":
        raise HTTPException(status_code=409, detail="Recording session is not active.")

    page_map: dict[str, RecordedPage] = {
        page.url: page for page in session.pages
    }
    for item in payload.pages:
        page = page_map.get(item.url)
        if not page:
            module_name = item.module_name.strip() or "Unassigned"
            module_id = "MOD-UNASSIGNED" if module_name == "Unassigned" else (
                f"MOD-{hashlib.sha256(module_name.lower().encode()).hexdigest()[:8].upper()}"
            )
            page = RecordedPage(
                page_code=f"PAGE-{uuid.uuid4().hex[:8].upper()}",
                session_id=session.id,
                page_name=item.page_name or item.title or urlparse(item.url).path or "Unassigned Page",
                module_id=module_id,
                module_name=module_name,
                url=item.url,
                title=item.title,
                navigation_event=item.navigation_event,
            )
            db.add(page)
            session.pages.append(page)
            db.flush()
            page_map[item.url] = page

    api_map: dict[tuple[str, str], RecordedApi] = {
        (api.method.upper(), api.endpoint): api for api in session.apis
    }
    imp = db.query(CollectionImport).filter(CollectionImport.id == session.collection_import_id).first()
    if not imp:
        raise HTTPException(status_code=409, detail="Recording session inventory is unavailable.")
    for item in payload.apis:
        key = (item.method.upper(), item.endpoint)
        api = api_map.get(key)
        if not api:
            api = RecordedApi(
                api_code=f"API-{uuid.uuid4().hex[:8].upper()}",
                session_id=session.id,
                api_name=item.api_name,
                endpoint=item.endpoint,
                method=item.method.upper(),
                request_headers=mask_dict(item.request_headers),
                query_params=mask_dict(item.query_params),
                request_payload=mask_dict(item.request_payload),
                response_status=item.response_status,
                response_headers=mask_dict(item.response_headers),
                response_schema=mask_dict(item.response_schema),
                authentication=item.authentication,
                source_page=item.source_page,
            )
            db.add(api)
            session.apis.append(api)
            db.flush()
            api_map[key] = api

            source_page = next((p for p in session.pages if p.url == item.source_page), None)
            module_name = source_page.module_name if source_page else "Unassigned"
            module_id = source_page.module_id if source_page else "MOD-UNASSIGNED"
            parsed = urlparse(item.endpoint)
            ep = ApiEndpoint(
                endpoint_code=f"EP-{uuid.uuid4().hex[:6].upper()}",
                import_id=imp.id,
                project_name=session.application_name,
                release_version="Recorded",
                module_id=module_id,
                module_name=module_name,
                folder_name="Browser Recording",
                api_name=item.api_name,
                method=item.method.upper(),
                url=item.endpoint,
                path_template=parsed.path or "/",
                auth_type=item.authentication,
                request_type="JSON",
                headers=mask_dict(item.request_headers),
                query_params=mask_dict(item.query_params),
                path_params=[],
                request_body=mask_dict(item.request_payload),
                response_schemas=mask_dict(item.response_schema),
                examples=[],
            )
            db.add(ep)
            db.flush()
            api.endpoint_id = ep.id
            imp.total_endpoints = db.query(ApiEndpoint).filter(ApiEndpoint.import_id == imp.id).count()
        else:
            api.request_headers = mask_dict(item.request_headers)
            api.query_params = mask_dict(item.query_params)
            api.request_payload = mask_dict(item.request_payload)
            api.response_status = item.response_status
            api.response_headers = mask_dict(item.response_headers)
            api.response_schema = mask_dict(item.response_schema)
            api.authentication = item.authentication
            if item.source_page:
                api.source_page = item.source_page
            if api.endpoint_id:
                endpoint = db.query(ApiEndpoint).filter(ApiEndpoint.id == api.endpoint_id).first()
                if endpoint:
                    endpoint.headers = mask_dict(item.request_headers)
                    endpoint.query_params = mask_dict(item.query_params)
                    endpoint.request_body = mask_dict(item.request_payload)
                    endpoint.response_schemas = mask_dict(item.response_schema)

        valid_page_ids = {page.id for page in session.pages}
        linked_ids = set(item.source_page_ids) & valid_page_ids
        if item.source_page:
            linked_ids.update(p.id for p in session.pages if p.url == item.source_page)
        for page_id in linked_ids:
            if not db.query(RecordedApiPage).filter(
                RecordedApiPage.api_id == api.id,
                RecordedApiPage.page_id == page_id,
            ).first():
                db.add(RecordedApiPage(api_id=api.id, page_id=page_id))

    session.errors = list(dict.fromkeys([*session.errors, *payload.errors]))
    session.capture_limitations = list(dict.fromkeys([
        *session.capture_limitations,
        *payload.capture_limitations,
    ]))
    _log_audit(db, actor, "capture_recording", "recording_session", session.recording_code, {
        "pages": len(payload.pages),
        "apis": len(payload.apis),
    })
    db.commit()
    db.refresh(session)
    return {
        "session_id": session.id,
        "pages_count": len(session.pages),
        "apis_count": len(session.apis),
        "status": session.status,
    }


@app.post("/api/recording-sessions/{session_id}/stop", response_model=RecordingSessionOut)
def stop_recording_session(
    session_id: int,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("record:write")),
):
    session = db.query(RecordingSession).filter(RecordingSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Recording session not found.")
    if session.status == "Stopped":
        return _recording_session_out(session)
    browser_recording_manager.stop(session.id)
    session.status = "Stopped"
    session.stopped_by = actor.username
    session.stopped_at = datetime.now(timezone.utc)
    _log_audit(db, actor, "stop_recording", "recording_session", session.recording_code)
    db.commit()
    db.refresh(session)
    return _recording_session_out(session)


@app.get("/api/recording-sessions/{session_id}/pages", response_model=list[RecordedPageOut])
def list_recorded_pages(session_id: int, db: Session = Depends(get_db)):
    session = db.query(RecordingSession).filter(RecordingSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Recording session not found.")
    return session.pages


@app.patch("/api/recording-sessions/{session_id}/pages/{page_id}", response_model=RecordedPageOut)
def update_recorded_page_module(
    session_id: int,
    page_id: int,
    payload: RecordedPageUpdate,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("record:write")),
):
    page = db.query(RecordedPage).filter(
        RecordedPage.id == page_id,
        RecordedPage.session_id == session_id,
    ).first()
    if not page:
        raise HTTPException(status_code=404, detail="Recorded page not found.")
    module_name = payload.module_name.strip() or "Unassigned"
    page.module_name = module_name
    page.module_id = "MOD-UNASSIGNED" if module_name == "Unassigned" else (
        f"MOD-{hashlib.sha256(module_name.lower().encode()).hexdigest()[:8].upper()}"
    )
    for link in page.api_links:
        if link.api.endpoint_id:
            endpoint = db.query(ApiEndpoint).filter(ApiEndpoint.id == link.api.endpoint_id).first()
            if endpoint:
                endpoint.module_id = page.module_id
                endpoint.module_name = page.module_name
    _log_audit(db, actor, "update_recorded_page_module", "recorded_page", str(page.id), {
        "module_name": page.module_name,
    })
    db.commit()
    db.refresh(page)
    return page


@app.get("/api/recording-sessions/{session_id}/apis", response_model=list[RecordedApiOut])
def list_recorded_apis(session_id: int, db: Session = Depends(get_db)):
    session = db.query(RecordingSession).filter(RecordingSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Recording session not found.")
    return session.apis


@app.post("/api/recording-sessions/{session_id}/scan", response_model=ScanJobOut)
def launch_recording_session_scan(
    session_id: int,
    payload: RecordingSessionScanRequest,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("scan:run")),
):
    session = db.query(RecordingSession).filter(RecordingSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Recording session not found.")
    if session.status != "Stopped":
        raise HTTPException(status_code=409, detail="Stop recording before starting a security scan.")
    if not session.environment_id:
        raise HTTPException(status_code=400, detail="Recording session has no target environment.")
    launch = ScanLaunchRequest(
        project_name=session.application_name,
        environment_id=session.environment_id,
        scan_mode=payload.scan_mode,
        approved=payload.approved,
        security_categories=payload.security_categories,
        recording_session_id=session.id,
    )
    return launch_scan(launch, sync=True, db=db, actor=actor)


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
        elif scan.endpoint_ids:
            q = q.filter(ApiEndpoint.id.in_(scan.endpoint_ids))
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
    if payload.scan_mode == "active" and not payload.approved:
        raise HTTPException(status_code=403, detail="Active scanning requires explicit approved=true confirmation.")
    env = db.query(EnvironmentConfig).filter(EnvironmentConfig.id == payload.environment_id).first()
    if not env:
        raise HTTPException(status_code=404, detail="Target environment not found.")
    if not env.is_authorized:
        raise HTTPException(status_code=403, detail=f"Environment '{env.name}' is not authorized for scanning.")
    if env.is_production and payload.scan_mode == "active" and not env.prod_approved:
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
    if payload.recording_session_id:
        recording_session = db.query(RecordingSession).filter(
            RecordingSession.id == payload.recording_session_id
        ).first()
        if not recording_session:
            raise HTTPException(status_code=404, detail="Recording session not found.")
        endpoint_ids = [api.endpoint_id for api in recording_session.apis if api.endpoint_id]
        if endpoint_ids:
            ep_q = ep_q.filter(ApiEndpoint.id.in_(endpoint_ids))
        else:
            ep_q = ep_q.filter(False)
    elif payload.endpoint_ids:
        ep_q = ep_q.filter(ApiEndpoint.id.in_(payload.endpoint_ids))
    elif payload.module_filter:
        ep_q = ep_q.filter(ApiEndpoint.module_id == payload.module_filter)
    elif payload.collection_id:
        ep_q = ep_q.filter(ApiEndpoint.import_id == payload.collection_id)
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

    recording_summary: dict[str, Any] = {}
    if payload.recording_session_id:
        recording_session = db.query(RecordingSession).filter(
            RecordingSession.id == payload.recording_session_id
        ).first()
        if recording_session:
            modules = {page.module_id for page in recording_session.pages}
            recording_summary = {
                "recording_session_id": recording_session.id,
                "recording_code": recording_session.recording_code,
                "application_name": recording_session.application_name,
                "target_url": recording_session.target_url,
                "pages_discovered": len(recording_session.pages),
                "modules_discovered": len(modules),
                "apis_discovered": len(recording_session.apis),
            }

    scan = ScanJob(
        scan_code=f"SCAN-{uuid.uuid4().hex[:6].upper()}",
        project_name=payload.project_name,
        release_version=payload.release_version,
        module_filter=payload.module_filter,
        environment_id=env.id,
        recording_session_id=payload.recording_session_id,
        auth_profile_id=auth.id if auth else None,
        scan_mode=payload.scan_mode,
        status="Queued",
        approved_by=actor.username,
        started_by=actor.username,
        zap_used=payload.use_zap,
        collection_filter=payload.collection_id,
        endpoint_ids=[ep.id for ep in endpoints],
        security_categories=payload.security_categories or ["Authentication", "Authorization", "Input Validation", "API Configuration", "Sensitive Data", "Rate Limiting", "Business Logic"],
        approval_summary={
            "collection_id": payload.collection_id,
            "module_id": payload.module_filter,
            "environment_id": env.id,
            "environment": env.name,
            "endpoint_count": len(endpoints),
            "scan_mode": payload.scan_mode,
            "approved": payload.approved,
            "categories": payload.security_categories,
            "request_rate_limit": env.rate_limit_rps,
            "max_requests": env.max_requests_per_scan,
            **recording_summary,
        },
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


@app.get("/api/scans/{scan_id}/export")
def export_scan_report(
    scan_id: int,
    fmt: str = Query("pdf", pattern="^(pdf|docx)$"),
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("report:export")),
):
    scan = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    env = db.query(EnvironmentConfig).filter(EnvironmentConfig.id == scan.environment_id).first()
    findings = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.scan_id == scan.id).all()
    if fmt == "docx":
        content = export_scan_docx(scan, findings, env)
        media_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    else:
        content = export_scan_pdf(scan, findings, env)
        media_type = "application/pdf"
    _log_audit(db, actor, "export_scan_report", "scan_job", scan.scan_code, {"format": fmt, "findings": len(findings)})
    db.commit()
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{scan.scan_code}_security_report.{fmt}"'},
    )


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
    collection_id: int | None = None,
    scan_id: int | None = None,
    release_version: str | None = None,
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
    if scan_id:
        q = q.filter(VulnerabilityFinding.scan_id == scan_id)
    if release_version:
        q = q.filter(VulnerabilityFinding.release_version == release_version)
    if collection_id:
        q = q.join(ApiEndpoint).filter(ApiEndpoint.import_id == collection_id)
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


@app.get("/api/findings/export")
def export_findings(
    fmt: str = Query("xlsx", pattern="^(xlsx|csv|pdf)$"),
    collection_id: int | None = None,
    module_id: str | None = None,
    scan_id: int | None = None,
    release_version: str | None = None,
    severity: str | None = None,
    db: Session = Depends(get_db),
    actor: ActorContext = Depends(require_permission("report:export")),
):
    q = db.query(VulnerabilityFinding)
    if severity:
        q = q.filter(VulnerabilityFinding.severity == severity)
    if module_id:
        q = q.filter(VulnerabilityFinding.module_id == module_id)
    if scan_id:
        q = q.filter(VulnerabilityFinding.scan_id == scan_id)
    if release_version:
        q = q.filter(VulnerabilityFinding.release_version == release_version)
    if collection_id:
        q = q.join(ApiEndpoint).filter(ApiEndpoint.import_id == collection_id)
    findings = q.order_by(VulnerabilityFinding.id.desc()).all()
    _log_audit(db, actor, "export_findings", "vulnerability_findings", fmt, {
        "count": len(findings),
        "collection_id": collection_id,
        "module_id": module_id,
        "scan_id": scan_id,
    })
    db.commit()
    if fmt == "csv":
        content = export_findings_csv(findings)
        media_type = "text/csv"
    elif fmt == "pdf":
        content = export_findings_pdf(findings)
        media_type = "application/pdf"
    else:
        content = export_findings_excel(findings)
        media_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="digipay_vulnerability_findings.{fmt}"'},
    )


# ---------- Dashboard (FR-009) ----------
@app.get("/api/dashboard")
def get_dashboard(
    project_name: str | None = None,
    release_version: str | None = None,
    module_id: str | None = None,
    import_id: int | None = None,
    method: str | None = None,
    scan_status: str | None = None,
    from_date: str | None = None,
    db: Session = Depends(get_db),
):
    ep_q = db.query(ApiEndpoint)
    f_q = db.query(VulnerabilityFinding)
    if import_id:
        ep_q = ep_q.filter(ApiEndpoint.import_id == import_id)
        matching_ep_ids = [ep.id for ep in ep_q.all()]
        f_q = f_q.filter(VulnerabilityFinding.endpoint_id.in_(matching_ep_ids)) if matching_ep_ids else f_q.filter(False)
    if project_name:
        ep_q = ep_q.filter(ApiEndpoint.project_name == project_name)
        f_q = f_q.filter(VulnerabilityFinding.project_name == project_name)
    if release_version:
        ep_q = ep_q.filter(ApiEndpoint.release_version == release_version)
        f_q = f_q.filter(VulnerabilityFinding.release_version == release_version)
    if module_id:
        ep_q = ep_q.filter(ApiEndpoint.module_id == module_id)
        f_q = f_q.filter(VulnerabilityFinding.module_id == module_id)
    if method:
        ep_q = ep_q.filter(ApiEndpoint.method == method.upper())
    if scan_status:
        ep_q = ep_q.filter(ApiEndpoint.scan_status == scan_status)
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
    modules: dict[str, dict[str, Any]] = {}
    for endpoint in endpoints:
        modules.setdefault(endpoint.module_id, {
            "module_id": endpoint.module_id,
            "module_name": endpoint.module_name,
        })
    for module in modules.values():
        mod_eps = [e for e in endpoints if e.module_id == module["module_id"]]
        mod_tested = [e for e in mod_eps if e.scan_status == "Completed"]
        mod_findings = [f for f in active_findings if f.module_id == module["module_id"] and f.lifecycle_status not in ("Retest Passed", "Closed")]
        module_coverage.append({
            **module,
            "total_apis": len(mod_eps),
            "tested_apis": len(mod_tested),
            "open_findings": len(mod_findings),
            "coverage_pct": round((len(mod_tested) / len(mod_eps)) * 100, 1) if mod_eps else 0.0,
        })

    return {
        "total_imported_collections": db.query(CollectionImport).count(),
        "total_api_modules": len(modules),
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


# ---------- Reports & Jenkins (FR-010 / CR-08) ----------
@app.get("/api/jenkins/config")
def jenkins_config(db: Session = Depends(get_db)):
    return {
        "integration": "DigiPay API Security Agent Jenkins Runner",
        "health_endpoint": "/api/health",
        "scan_endpoint": "/api/scans",
        "report_endpoint": "/api/reports/export",
        "recommended_report_formats": ["json", "xlsx", "csv", "html"],
        "credentials": "Store API credentials and auth tokens in Jenkins Credentials; never commit secrets.",
        "execution_modes": ["manual", "scheduled", "release-based", "selected-module"],
        "security_gate_defaults": {
            "critical": {"limit": 1, "action": "Block release recommendation"},
            "high": {"limit": 5, "action": "Require review and approval"},
            "medium": {"limit": None, "action": "Review based on risk and business impact"},
            "low": {"limit": None, "action": "Track for remediation"},
        },
        "pipeline_steps": [
            "Checkout source code",
            "Load selected Postman collection",
            "Validate API and environment configuration",
            "Execute approved security scan",
            "Collect scan results",
            "Generate and archive reports",
            "Evaluate security thresholds",
            "Notify QA and Development",
        ],
        "human_approval": "Pipeline success or report generation does not automatically approve a release.",
    }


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
        return Response(
            content=index_file.read_text(encoding="utf-8"),
            media_type="text/html",
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Pragma": "no-cache",
                "Expires": "0",
            },
        )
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
