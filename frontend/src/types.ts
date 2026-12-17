export type UserRole = 'QA Lead' | 'QA Engineer' | 'Developer' | 'Technical Lead' | 'Administrator';

export interface HealthStatus {
  status: string;
  service: string;
  version: string;
  database: string;
  ai_engine: string;
  running_scans: number;
  zap: {
    configured: boolean;
    connected: boolean;
    status: string;
    version: string | null;
  };
}

export interface ModuleCoverage {
  module_id: string;
  module_name: string;
  total_apis: number;
  tested_apis: number;
  open_findings: number;
  coverage_pct: number;
}

export interface DashboardData {
  total_imported_collections: number;
  total_api_modules: number;
  total_apis_discovered: number;
  total_apis_tested: number;
  total_test_cases_generated: number;
  total_test_cases_executed: number;
  passed_test_cases: number;
  failed_test_cases: number;
  critical_vulnerabilities: number;
  high_vulnerabilities: number;
  medium_vulnerabilities: number;
  low_vulnerabilities: number;
  pending_findings: number;
  resolved_findings: number;
  retest_passed: number;
  retest_failed: number;
  module_coverage: ModuleCoverage[];
}

export interface EnvironmentConfig {
  id: number;
  name: string;
  base_url: string;
  env_type: string;
  is_authorized: boolean;
  is_production: boolean;
  prod_approved: boolean;
  prod_approved_by: string | null;
  rate_limit_rps: number;
  max_concurrency: number;
  max_requests_per_scan: number;
  request_timeout_sec: number;
  excluded_patterns: string[];
  variables: Record<string, string>;
  status: string;
  last_validation_at: string | null;
}

export interface AuthProfile {
  id: number;
  name: string;
  auth_type: string;
  header_name: string;
  header_prefix: string;
  masked_token: string;
  masked_secondary_token: string;
  primary_test_user_id: string;
  secondary_test_user_id: string;
  is_isolated_test_account: boolean;
}

export interface AuthMapping {
  endpoint_id: number;
  collection_id: number;
  collection: string;
  module: string;
  api_name: string;
  endpoint: string;
  authentication_type: string;
  authentication_required: string;
  configuration_status: string;
  recommendation: string;
  validation_status: string;
  source: string;
}

export interface CollectionImport {
  id: number;
  project_name: string;
  release_version: string;
  source_type: string;
  source_name: string;
  format_version: string;
  total_endpoints: number;
  warnings: string[];
  sync_status: string;
  collection_key: string;
  collection_version_id: string;
  previous_import_id: number | null;
  change_summary: Record<string, unknown>;
  imported_by: string;
  created_at: string;
}

export interface DocComparison {
  ready: boolean;
  message?: string;
  postman_source?: string;
  openapi_source?: string;
  matched_count?: number;
  missing_in_openapi_count?: number;
  missing_in_postman_count?: number;
  inconsistency_count?: number;
  matched?: { method: string; path: string; api_name: string }[];
  missing_in_openapi?: { method: string; path: string; api_name: string }[];
  missing_in_postman?: { method: string; path: string; api_name: string }[];
  inconsistencies?: { method: string; path: string; issue: string }[];
}

export interface ApiEndpoint {
  id: number;
  import_id: number;
  endpoint_code: string;
  project_name: string;
  release_version: string;
  module_id: string;
  module_name: string;
  folder_name: string;
  api_name: string;
  method: string;
  url: string;
  path_template: string;
  auth_type: string;
  request_type: string;
  headers: Record<string, string>;
  query_params: { key: string; value?: string; required?: boolean }[];
  path_params: { key: string; value?: string }[];
  request_body: Record<string, unknown>;
  response_schemas: Record<string, unknown>;
  examples: { name: string; status: string; code: number; body_preview: string }[];
  has_scripts: boolean;
  script_warnings: string[];
  doc_status: string;
  security_status: string;
  scan_status: string;
  is_destructive: boolean;
}

export interface SecurityTestCase {
  id: number;
  test_case_code: string;
  endpoint_id: number;
  api_name: string;
  security_category: string;
  test_scenario: string;
  preconditions: string;
  test_steps: string[];
  expected_result: string;
  risk_level: string;
  check_key: string;
  is_approved: boolean;
  is_executed: boolean;
  is_verified: boolean;
  execution_status: string;
  generation_source: string;
  remarks: string;
  required_test_data: Record<string, unknown>;
  verification_status: string;
  verified_by: string | null;
  verified_at: string | null;
  verification_method: string;
  verification_remarks: string;
  ai_confidence: number | null;
}

export interface ScanJob {
  id: number;
  scan_code: string;
  project_name: string;
  release_version: string;
  module_filter: string | null;
  environment_id: number;
  recording_session_id: number | null;
  scan_mode: string;
  status: string;
  total_checks: number;
  completed_checks: number;
  findings_count: number;
  cancel_requested: boolean;
  approved_by: string;
  started_by: string;
  zap_used: boolean;
  error_message: string | null;
  collection_filter: number | null;
  endpoint_ids: number[];
  security_categories: string[];
  approval_summary: Record<string, unknown>;
  execution_log: string[];
  started_at: string | null;
  completed_at: string | null;
}

export interface RetestHistory {
  id: number;
  retested_by: string;
  previous_status: string;
  new_status: string;
  passed: boolean;
  comparison_summary: string;
  created_at: string;
}

export interface VulnerabilityFinding {
  id: number;
  vuln_code: string;
  module_id: string;
  title: string;
  api_endpoint: string;
  http_method: string;
  security_category: string;
  description: string;
  risk_business_impact: string;
  severity: string;
  cvss_score: number;
  cvss_vector: string;
  evidence: Record<string, unknown>;
  recommended_remediation: string;
  confidence_level: string;
  validation_status: string;
  lifecycle_status: string;
  ai_analysis: string;
  retests: RetestHistory[];
  scan_id: number;
  endpoint_id: number;
  test_case_id: number | null;
  project_name: string;
  release_version: string;
  collection_name: string;
  collection_version_id: string;
  api_name: string;
}

export interface RecordingSession {
  id: number;
  recording_code: string;
  application_name: string;
  target_url: string;
  environment: string;
  status: string;
  started_by: string;
  stopped_by: string | null;
  started_at: string;
  stopped_at: string | null;
  consent_confirmed: boolean;
  authorized_scope_confirmed: boolean;
  errors: string[];
  capture_limitations: string[];
  environment_id: number | null;
  collection_import_id: number | null;
  pages_count: number;
  apis_count: number;
}

export interface RecordedPage {
  id: number;
  page_code: string;
  session_id: number;
  page_name: string;
  module_id: string;
  module_name: string;
  url: string;
  title: string;
  navigation_event: string;
  discovered_at: string;
}

export interface RecordedApi {
  id: number;
  api_code: string;
  session_id: number;
  endpoint_id: number | null;
  api_name: string;
  endpoint: string;
  method: string;
  request_headers: Record<string, unknown>;
  query_params: unknown[];
  request_payload: Record<string, unknown>;
  response_status: number | null;
  response_headers: Record<string, unknown>;
  response_schema: Record<string, unknown>;
  authentication: string;
  source_page: string;
  timestamp: string;
  page_ids: number[];
}
