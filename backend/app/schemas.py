from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field


class EnvironmentCreate(BaseModel):
    name: str
    base_url: str
    env_type: str = "QA"
    is_authorized: bool = True
    is_production: bool = False
    prod_approved: bool = False
    rate_limit_rps: int = Field(default=5, ge=1, le=50)
    max_concurrency: int = Field(default=3, ge=1, le=20)
    max_requests_per_scan: int = Field(default=150, ge=10, le=2000)
    request_timeout_sec: float = Field(default=10.0, ge=1.0, le=60.0)
    excluded_patterns: list[str] = Field(default_factory=lambda: ["/payout/execute", "/transfer/confirm"])
    variables: dict[str, str] = Field(default_factory=dict)


class EnvironmentOut(BaseModel):
    id: int
    name: str
    base_url: str
    env_type: str
    is_authorized: bool
    is_production: bool
    prod_approved: bool
    prod_approved_by: str | None
    rate_limit_rps: int
    max_concurrency: int
    max_requests_per_scan: int
    request_timeout_sec: float
    excluded_patterns: list[str]
    variables: dict[str, str]
    status: str
    last_validation_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class AuthProfileCreate(BaseModel):
    name: str
    auth_type: str = "bearer"
    header_name: str = "Authorization"
    header_prefix: str = "Bearer"
    token: str = ""
    secondary_token: str = ""
    oauth_token_url: str | None = None
    client_id: str = ""
    client_secret: str = ""
    primary_test_user_id: str = "usr_1001"
    secondary_test_user_id: str = "usr_1002"
    is_isolated_test_account: bool = True


class AuthProfileOut(BaseModel):
    id: int
    name: str
    auth_type: str
    header_name: str
    header_prefix: str
    masked_token: str
    masked_secondary_token: str
    oauth_token_url: str | None
    primary_test_user_id: str
    secondary_test_user_id: str
    is_isolated_test_account: bool
    created_at: datetime


class CollectionImportOut(BaseModel):
    id: int
    project_name: str
    release_version: str
    source_type: str
    source_name: str
    format_version: str
    total_endpoints: int
    collection_variables: dict[str, Any]
    warnings: list[str]
    doc_comparison: dict[str, Any]
    sync_status: str
    collection_key: str
    collection_version_id: str
    previous_import_id: int | None
    change_summary: dict[str, Any]
    imported_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class EndpointOut(BaseModel):
    id: int
    endpoint_code: str
    import_id: int
    project_name: str
    release_version: str
    module_id: str
    module_name: str
    folder_name: str
    api_name: str
    method: str
    url: str
    path_template: str
    auth_type: str
    request_type: str
    headers: dict[str, Any]
    query_params: list[Any]
    path_params: list[Any]
    request_body: dict[str, Any]
    response_schemas: dict[str, Any]
    examples: list[Any]
    has_scripts: bool
    script_warnings: list[str]
    doc_status: str
    security_status: str
    scan_status: str
    is_destructive: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TestCaseGenerateRequest(BaseModel):
    endpoint_ids: list[int] | None = None
    module_id: str | None = None
    collection_id: int | None = None
    include_owasp_categories: list[str] | None = None


class TestCaseUpdateRequest(BaseModel):
    is_approved: bool | None = None
    is_verified: bool | None = None
    verification_status: str | None = None
    verification_method: str | None = None
    verification_remarks: str | None = None
    ai_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    remarks: str | None = None


class SecurityTestCaseOut(BaseModel):
    id: int
    test_case_code: str
    endpoint_id: int
    api_name: str
    security_category: str
    test_scenario: str
    preconditions: str
    test_steps: list[str]
    required_test_data: dict[str, Any]
    expected_result: str
    risk_level: str
    check_key: str
    is_approved: bool
    is_executed: bool
    is_verified: bool
    execution_status: str
    evidence: dict[str, Any]
    remarks: str
    verification_status: str
    verified_by: str | None
    verified_at: datetime | None
    verification_method: str
    verification_remarks: str
    ai_confidence: float | None
    generation_source: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanLaunchRequest(BaseModel):
    project_name: str = "DigiPay Core"
    release_version: str = "v1.0.0"
    module_filter: str | None = None
    endpoint_ids: list[int] | None = None
    environment_id: int
    auth_profile_id: int | None = None
    scan_mode: str = "active"  # passive | active
    use_zap: bool = False
    collection_id: int | None = None
    security_categories: list[str] = Field(default_factory=list)
    approved: bool = False
    recording_session_id: int | None = None


class ScanJobOut(BaseModel):
    id: int
    scan_code: str
    project_name: str
    release_version: str
    module_filter: str | None
    environment_id: int
    recording_session_id: int | None
    auth_profile_id: int | None
    scan_mode: str
    status: str
    total_checks: int
    completed_checks: int
    findings_count: int
    cancel_requested: bool
    approved_by: str
    started_by: str
    zap_used: bool
    collection_filter: int | None
    endpoint_ids: list[int]
    security_categories: list[str]
    approval_summary: dict[str, Any]
    error_message: str | None
    execution_log: list[str]
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class FindingValidationUpdate(BaseModel):
    validation_status: str | None = None  # Potential, Confirmed, False Positive
    lifecycle_status: str | None = None   # Open, Assigned, Fix In Progress, Ready for Retest, Retest Passed, Retest Failed, Risk Accepted, Closed
    severity: str | None = None
    remarks: str | None = None


class RetestRequest(BaseModel):
    environment_id: int
    auth_profile_id: int | None = None


class RetestHistoryOut(BaseModel):
    id: int
    finding_id: int
    retested_by: str
    previous_status: str
    new_status: str
    passed: bool
    previous_evidence: dict[str, Any]
    new_evidence: dict[str, Any]
    comparison_summary: str
    created_at: datetime

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: int
    vuln_code: str
    scan_id: int
    endpoint_id: int
    test_case_id: int | None
    project_name: str
    release_version: str
    module_id: str
    title: str
    api_endpoint: str
    http_method: str
    security_category: str
    description: str
    risk_business_impact: str
    severity: str
    cvss_score: float
    cvss_vector: str
    evidence: dict[str, Any]
    recommended_remediation: str
    confidence_level: str
    validation_status: str
    lifecycle_status: str
    check_key: str
    ai_analysis: str
    created_at: datetime
    updated_at: datetime
    retests: list[RetestHistoryOut] = []
    collection_name: str = ""
    collection_version_id: str = ""
    api_name: str = ""

    model_config = {"from_attributes": True}


class AuditLogOut(BaseModel):
    id: int
    actor: str
    role: str
    action: str
    resource_type: str
    resource_id: str
    details: dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}


class RecordingSessionStart(BaseModel):
    application_url: str
    application_name: str = ""
    environment: str = "QA"
    consent_confirmed: bool = False
    authorized_scope_confirmed: bool = False


class RecordedPageInput(BaseModel):
    page_name: str
    module_name: str = "Unassigned"
    url: str
    title: str = ""
    navigation_event: str = "page-load"


class RecordedApiInput(BaseModel):
    api_name: str
    endpoint: str
    method: str = "GET"
    request_headers: dict[str, Any] = Field(default_factory=dict)
    query_params: list[Any] = Field(default_factory=list)
    request_payload: dict[str, Any] = Field(default_factory=dict)
    response_status: int | None = None
    response_headers: dict[str, Any] = Field(default_factory=dict)
    response_schema: dict[str, Any] = Field(default_factory=dict)
    authentication: str = "Unknown"
    source_page: str = ""
    source_page_ids: list[int] = Field(default_factory=list)


class RecordingCaptureInput(BaseModel):
    pages: list[RecordedPageInput] = Field(default_factory=list)
    apis: list[RecordedApiInput] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    capture_limitations: list[str] = Field(default_factory=list)


class RecordingSessionScanRequest(BaseModel):
    scan_mode: str = "passive"
    approved: bool = False
    security_categories: list[str] = Field(default_factory=list)


class RecordingBrowserStatus(BaseModel):
    status: str
    errors: list[str] = Field(default_factory=list)
    capture_limitations: list[str] = Field(default_factory=list)


class RecordingSessionOut(BaseModel):
    id: int
    recording_code: str
    application_name: str
    target_url: str
    environment: str
    status: str
    started_by: str
    stopped_by: str | None
    started_at: datetime
    stopped_at: datetime | None
    consent_confirmed: bool
    authorized_scope_confirmed: bool
    errors: list[str]
    capture_limitations: list[str]
    environment_id: int | None
    collection_import_id: int | None
    created_at: datetime
    pages_count: int = 0
    apis_count: int = 0

    model_config = {"from_attributes": True}


class RecordedPageOut(BaseModel):
    id: int
    page_code: str
    session_id: int
    page_name: str
    module_id: str
    module_name: str
    url: str
    title: str
    navigation_event: str
    discovered_at: datetime

    model_config = {"from_attributes": True}


class RecordedPageUpdate(BaseModel):
    module_name: str


class RecordedApiOut(BaseModel):
    id: int
    api_code: str
    session_id: int
    endpoint_id: int | None
    api_name: str
    endpoint: str
    method: str
    request_headers: dict[str, Any]
    query_params: list[Any]
    request_payload: dict[str, Any]
    response_status: int | None
    response_headers: dict[str, Any]
    response_schema: dict[str, Any]
    authentication: str
    source_page: str
    timestamp: datetime
    page_ids: list[int] = Field(default_factory=list)

    model_config = {"from_attributes": True}
