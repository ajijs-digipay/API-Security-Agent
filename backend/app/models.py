from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EnvironmentConfig(Base):
    __tablename__ = "environments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    env_type: Mapped[str] = mapped_column(String(40), default="QA")  # QA, UAT, Staging, Production
    is_authorized: Mapped[bool] = mapped_column(Boolean, default=True)
    is_production: Mapped[bool] = mapped_column(Boolean, default=False)
    prod_approved: Mapped[bool] = mapped_column(Boolean, default=False)
    prod_approved_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    rate_limit_rps: Mapped[int] = mapped_column(Integer, default=5)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=3)
    max_requests_per_scan: Mapped[int] = mapped_column(Integer, default=150)
    request_timeout_sec: Mapped[float] = mapped_column(Float, default=10.0)
    excluded_patterns: Mapped[list] = mapped_column(JSON, default=list)
    variables: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(40), default="Not Tested")
    last_validation_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuthProfile(Base):
    __tablename__ = "auth_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    auth_type: Mapped[str] = mapped_column(String(40), nullable=False)  # bearer, oauth2, jwt, apikey, basic
    header_name: Mapped[str] = mapped_column(String(80), default="Authorization")
    header_prefix: Mapped[str] = mapped_column(String(40), default="Bearer")
    encrypted_token: Mapped[str] = mapped_column(Text, default="")
    encrypted_secondary_token: Mapped[str] = mapped_column(Text, default="")
    oauth_token_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    encrypted_client_id: Mapped[str] = mapped_column(Text, default="")
    encrypted_client_secret: Mapped[str] = mapped_column(Text, default="")
    primary_test_user_id: Mapped[str] = mapped_column(String(80), default="usr_1001")
    secondary_test_user_id: Mapped[str] = mapped_column(String(80), default="usr_1002")
    is_isolated_test_account: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CollectionImport(Base):
    __tablename__ = "collection_imports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_name: Mapped[str] = mapped_column(String(120), default="DigiPay Core")
    release_version: Mapped[str] = mapped_column(String(60), default="v1.0.0")
    source_type: Mapped[str] = mapped_column(String(40), nullable=False)  # postman, openapi
    source_name: Mapped[str] = mapped_column(String(200), nullable=False)
    format_version: Mapped[str] = mapped_column(String(60), default="")
    total_endpoints: Mapped[int] = mapped_column(Integer, default=0)
    collection_variables: Mapped[dict] = mapped_column(JSON, default=dict)
    warnings: Mapped[list] = mapped_column(JSON, default=list)
    doc_comparison: Mapped[dict] = mapped_column(JSON, default=dict)
    sync_status: Mapped[str] = mapped_column(String(40), default="Imported")
    collection_key: Mapped[str] = mapped_column(String(200), default="")
    collection_version_id: Mapped[str] = mapped_column(String(80), default="")
    previous_import_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    change_summary: Mapped[dict] = mapped_column(JSON, default=dict)
    imported_by: Mapped[str] = mapped_column(String(120), default="qa-lead")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    endpoints: Mapped[list["ApiEndpoint"]] = relationship(back_populates="collection_import", cascade="all, delete-orphan")


class RecordingSession(Base):
    __tablename__ = "recording_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    recording_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    application_name: Mapped[str] = mapped_column(String(120), default="")
    target_url: Mapped[str] = mapped_column(String(1000), nullable=False)
    environment: Mapped[str] = mapped_column(String(40), default="QA")
    status: Mapped[str] = mapped_column(String(40), default="Recording")
    started_by: Mapped[str] = mapped_column(String(120), nullable=False)
    stopped_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consent_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    authorized_scope_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    errors: Mapped[list] = mapped_column(JSON, default=list)
    capture_limitations: Mapped[list] = mapped_column(JSON, default=list)
    environment_id: Mapped[int | None] = mapped_column(ForeignKey("environments.id", ondelete="SET NULL"), nullable=True)
    collection_import_id: Mapped[int | None] = mapped_column(ForeignKey("collection_imports.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    pages: Mapped[list["RecordedPage"]] = relationship(back_populates="session", cascade="all, delete-orphan")
    apis: Mapped[list["RecordedApi"]] = relationship(back_populates="session", cascade="all, delete-orphan")

    @property
    def pages_count(self) -> int:
        return len(self.pages)

    @property
    def apis_count(self) -> int:
        return len(self.apis)


class RecordedPage(Base):
    __tablename__ = "recorded_pages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    page_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    session_id: Mapped[int] = mapped_column(ForeignKey("recording_sessions.id", ondelete="CASCADE"), nullable=False)
    page_name: Mapped[str] = mapped_column(String(200), nullable=False)
    module_id: Mapped[str] = mapped_column(String(40), default="MOD-UNASSIGNED")
    module_name: Mapped[str] = mapped_column(String(120), default="Unassigned")
    url: Mapped[str] = mapped_column(String(1000), nullable=False)
    title: Mapped[str] = mapped_column(String(240), default="")
    navigation_event: Mapped[str] = mapped_column(String(80), default="page-load")
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    session: Mapped["RecordingSession"] = relationship(back_populates="pages")
    api_links: Mapped[list["RecordedApiPage"]] = relationship(back_populates="page", cascade="all, delete-orphan")


class RecordedApi(Base):
    __tablename__ = "recorded_apis"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    api_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    session_id: Mapped[int] = mapped_column(ForeignKey("recording_sessions.id", ondelete="CASCADE"), nullable=False)
    endpoint_id: Mapped[int | None] = mapped_column(ForeignKey("api_endpoints.id", ondelete="SET NULL"), nullable=True)
    api_name: Mapped[str] = mapped_column(String(240), nullable=False)
    endpoint: Mapped[str] = mapped_column(String(1000), nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    request_headers: Mapped[dict] = mapped_column(JSON, default=dict)
    query_params: Mapped[list] = mapped_column(JSON, default=list)
    request_payload: Mapped[dict] = mapped_column(JSON, default=dict)
    response_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_headers: Mapped[dict] = mapped_column(JSON, default=dict)
    response_schema: Mapped[dict] = mapped_column(JSON, default=dict)
    authentication: Mapped[str] = mapped_column(String(80), default="Unknown")
    source_page: Mapped[str] = mapped_column(String(1000), default="")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    session: Mapped["RecordingSession"] = relationship(back_populates="apis")
    page_links: Mapped[list["RecordedApiPage"]] = relationship(back_populates="api", cascade="all, delete-orphan")

    @property
    def page_ids(self) -> list[int]:
        return [link.page_id for link in self.page_links]


class RecordedApiPage(Base):
    __tablename__ = "recorded_api_pages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    api_id: Mapped[int] = mapped_column(ForeignKey("recorded_apis.id", ondelete="CASCADE"), nullable=False)
    page_id: Mapped[int] = mapped_column(ForeignKey("recorded_pages.id", ondelete="CASCADE"), nullable=False)

    api: Mapped["RecordedApi"] = relationship(back_populates="page_links")
    page: Mapped["RecordedPage"] = relationship(back_populates="api_links")


class ApiEndpoint(Base):
    __tablename__ = "api_endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    import_id: Mapped[int] = mapped_column(ForeignKey("collection_imports.id", ondelete="CASCADE"), nullable=False)
    project_name: Mapped[str] = mapped_column(String(120), default="DigiPay Core")
    release_version: Mapped[str] = mapped_column(String(60), default="v1.0.0")
    module_id: Mapped[str] = mapped_column(String(40), default="MOD-UNASSIGNED")
    module_name: Mapped[str] = mapped_column(String(80), default="Unassigned")
    folder_name: Mapped[str] = mapped_column(String(120), default="")
    api_name: Mapped[str] = mapped_column(String(200), nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    url: Mapped[str] = mapped_column(String(600), nullable=False)
    path_template: Mapped[str] = mapped_column(String(400), nullable=False)
    auth_type: Mapped[str] = mapped_column(String(60), default="None")
    request_type: Mapped[str] = mapped_column(String(60), default="JSON")
    headers: Mapped[dict] = mapped_column(JSON, default=dict)
    query_params: Mapped[list] = mapped_column(JSON, default=list)
    path_params: Mapped[list] = mapped_column(JSON, default=list)
    request_body: Mapped[dict] = mapped_column(JSON, default=dict)
    response_schemas: Mapped[dict] = mapped_column(JSON, default=dict)
    examples: Mapped[list] = mapped_column(JSON, default=list)
    has_scripts: Mapped[bool] = mapped_column(Boolean, default=False)
    script_warnings: Mapped[list] = mapped_column(JSON, default=list)
    doc_status: Mapped[str] = mapped_column(String(40), default="Unverified")  # Matched, Missing in OpenAPI, Missing in Postman, Unverified
    security_status: Mapped[str] = mapped_column(String(40), default="Not Tested")  # Not Tested, Passed, Failed
    scan_status: Mapped[str] = mapped_column(String(40), default="Pending")  # Pending, In Progress, Completed
    is_destructive: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    collection_import: Mapped["CollectionImport"] = relationship(back_populates="endpoints")
    test_cases: Mapped[list["SecurityTestCase"]] = relationship(back_populates="endpoint", cascade="all, delete-orphan")
    findings: Mapped[list["VulnerabilityFinding"]] = relationship(back_populates="endpoint", cascade="all, delete-orphan")


class SecurityTestCase(Base):
    __tablename__ = "security_test_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    test_case_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("api_endpoints.id", ondelete="CASCADE"), nullable=False)
    api_name: Mapped[str] = mapped_column(String(200), nullable=False)
    security_category: Mapped[str] = mapped_column(String(160), nullable=False)  # OWASP API1..API10
    test_scenario: Mapped[str] = mapped_column(Text, nullable=False)
    preconditions: Mapped[str] = mapped_column(Text, default="")
    test_steps: Mapped[list] = mapped_column(JSON, default=list)
    required_test_data: Mapped[dict] = mapped_column(JSON, default=dict)
    expected_result: Mapped[str] = mapped_column(Text, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(30), default="High")
    check_key: Mapped[str] = mapped_column(String(80), default="generic")
    is_approved: Mapped[bool] = mapped_column(Boolean, default=True)
    is_executed: Mapped[bool] = mapped_column(Boolean, default=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    execution_status: Mapped[str] = mapped_column(String(40), default="Generated")  # Generated, Pending, Passed, Failed, Error
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    remarks: Mapped[str] = mapped_column(Text, default="")
    generation_source: Mapped[str] = mapped_column(String(40), default="AI-Assisted")
    verification_status: Mapped[str] = mapped_column(String(40), default="AI Generated")
    verified_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verification_method: Mapped[str] = mapped_column(String(160), default="")
    verification_remarks: Mapped[str] = mapped_column(Text, default="")
    ai_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    endpoint: Mapped["ApiEndpoint"] = relationship(back_populates="test_cases")


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    project_name: Mapped[str] = mapped_column(String(120), default="DigiPay Core")
    release_version: Mapped[str] = mapped_column(String(60), default="v1.0.0")
    module_filter: Mapped[str | None] = mapped_column(String(40), nullable=True)
    environment_id: Mapped[int] = mapped_column(ForeignKey("environments.id"), nullable=False)
    recording_session_id: Mapped[int | None] = mapped_column(ForeignKey("recording_sessions.id", ondelete="SET NULL"), nullable=True)
    auth_profile_id: Mapped[int | None] = mapped_column(ForeignKey("auth_profiles.id"), nullable=True)
    scan_mode: Mapped[str] = mapped_column(String(20), default="active")  # passive, active
    status: Mapped[str] = mapped_column(String(40), default="Queued")  # Queued, Running, Completed, Failed, Cancelled
    total_checks: Mapped[int] = mapped_column(Integer, default=0)
    completed_checks: Mapped[int] = mapped_column(Integer, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    approved_by: Mapped[str] = mapped_column(String(120), default="qa-lead")
    started_by: Mapped[str] = mapped_column(String(120), default="qa-lead")
    zap_used: Mapped[bool] = mapped_column(Boolean, default=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    execution_log: Mapped[list] = mapped_column(JSON, default=list)
    collection_filter: Mapped[int | None] = mapped_column(Integer, nullable=True)
    endpoint_ids: Mapped[list] = mapped_column(JSON, default=list)
    security_categories: Mapped[list] = mapped_column(JSON, default=list)
    approval_summary: Mapped[dict] = mapped_column(JSON, default=dict)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VulnerabilityFinding(Base):
    __tablename__ = "vulnerability_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vuln_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("api_endpoints.id", ondelete="CASCADE"), nullable=False)
    test_case_id: Mapped[int | None] = mapped_column(ForeignKey("security_test_cases.id"), nullable=True)
    project_name: Mapped[str] = mapped_column(String(120), default="DigiPay Core")
    release_version: Mapped[str] = mapped_column(String(60), default="v1.0.0")
    module_id: Mapped[str] = mapped_column(String(40), default="MOD-UNASSIGNED")
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    api_endpoint: Mapped[str] = mapped_column(String(600), nullable=False)
    http_method: Mapped[str] = mapped_column(String(16), nullable=False)
    security_category: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    risk_business_impact: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(30), nullable=False)  # Critical, High, Medium, Low, Informational
    cvss_score: Mapped[float] = mapped_column(Float, default=7.5)
    cvss_vector: Mapped[str] = mapped_column(String(120), default="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    recommended_remediation: Mapped[str] = mapped_column(Text, nullable=False)
    confidence_level: Mapped[str] = mapped_column(String(30), default="High")  # High, Medium, Low
    validation_status: Mapped[str] = mapped_column(String(40), default="Potential")  # Potential, Confirmed, False Positive
    lifecycle_status: Mapped[str] = mapped_column(String(40), default="Open")
    # Open, Assigned, Fix In Progress, Ready for Retest, Retest Passed, Retest Failed, Risk Accepted, Closed
    check_key: Mapped[str] = mapped_column(String(80), default="generic")
    ai_analysis: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    endpoint: Mapped["ApiEndpoint"] = relationship(back_populates="findings")
    retests: Mapped[list["RetestHistory"]] = relationship(back_populates="finding", cascade="all, delete-orphan")

    @property
    def collection_name(self) -> str:
        return self.endpoint.collection_import.source_name if self.endpoint and self.endpoint.collection_import else ""

    @property
    def collection_version_id(self) -> str:
        return self.endpoint.collection_import.collection_version_id if self.endpoint and self.endpoint.collection_import else ""

    @property
    def api_name(self) -> str:
        return self.endpoint.api_name if self.endpoint else ""


class RetestHistory(Base):
    __tablename__ = "retest_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("vulnerability_findings.id", ondelete="CASCADE"), nullable=False)
    retested_by: Mapped[str] = mapped_column(String(120), nullable=False)
    previous_status: Mapped[str] = mapped_column(String(40), nullable=False)
    new_status: Mapped[str] = mapped_column(String(40), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, default=False)
    previous_evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    new_evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    comparison_summary: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    finding: Mapped["VulnerabilityFinding"] = relationship(back_populates="retests")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor: Mapped[str] = mapped_column(String(120), nullable=False)
    role: Mapped[str] = mapped_column(String(60), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(80), default="")
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
