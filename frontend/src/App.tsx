import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode2,
  KeyRound,
  Play,
  RefreshCw,
  Shield,
  Sparkles,
  Square,
  Upload,
} from 'lucide-react';
import { apiFetch, downloadReport, setActorContext } from './api';
import type {
  ApiEndpoint,
  AuthProfile,
  CollectionImport,
  DashboardData,
  DocComparison,
  EnvironmentConfig,
  HealthStatus,
  ScanJob,
  SecurityTestCase,
  UserRole,
  VulnerabilityFinding,
} from './types';

type Tab = 'dashboard' | 'import' | 'endpoints' | 'auth' | 'tests' | 'scanner' | 'findings' | 'reports';

const ROLES: UserRole[] = ['QA Lead', 'QA Engineer', 'Developer', 'Technical Lead', 'Administrator'];
const LIFECYCLE_STATES = [
  'Open', 'Assigned', 'Fix In Progress', 'Ready for Retest',
  'Retest Passed', 'Retest Failed', 'Risk Accepted', 'Closed',
];

export default function App() {
  const [tab, setTab] = useState<Tab>('dashboard');
  const [role, setRole] = useState<UserRole>('QA Lead');
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [imports, setImports] = useState<CollectionImport[]>([]);
  const [docComparison, setDocComparison] = useState<DocComparison | null>(null);
  const [endpoints, setEndpoints] = useState<ApiEndpoint[]>([]);
  const [environments, setEnvironments] = useState<EnvironmentConfig[]>([]);
  const [authProfiles, setAuthProfiles] = useState<AuthProfile[]>([]);
  const [testCases, setTestCases] = useState<SecurityTestCase[]>([]);
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [findings, setFindings] = useState<VulnerabilityFinding[]>([]);

  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(null);
  const [busy, setBusy] = useState(false);

  // Filters
  const [dashModule, setDashModule] = useState('');
  const [dashRelease, setDashRelease] = useState('');
  const [epModuleFilter, setEpModuleFilter] = useState('');
  const [epMethodFilter, setEpMethodFilter] = useState('');
  const [epStatusFilter, setEpStatusFilter] = useState('');
  const [epSearch, setEpSearch] = useState('');
  const [selectedEndpoint, setSelectedEndpoint] = useState<ApiEndpoint | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<VulnerabilityFinding | null>(null);

  // Import state
  const [projectName, setProjectName] = useState('DigiPay Core');
  const [releaseVersion, setReleaseVersion] = useState('v1.0.0');

  // Scan launch state
  const [scanEnvId, setScanEnvId] = useState<number>(1);
  const [scanAuthId, setScanAuthId] = useState<number>(1);
  const [scanMode, setScanMode] = useState<'active' | 'passive'>('active');
  const [scanModule, setScanModule] = useState('');
  const [useZap, setUseZap] = useState(false);

  // New Env / Auth forms
  const [envName, setEnvName] = useState('');
  const [envUrl, setEnvUrl] = useState('http://127.0.0.1:8010');
  const [envType, setEnvType] = useState('QA');
  const [envIsProd, setEnvIsProd] = useState(false);
  const [envRps, setEnvRps] = useState(5);

  const [authName, setAuthName] = useState('');
  const [authToken, setAuthToken] = useState('');
  const [authSecondaryToken, setAuthSecondaryToken] = useState('');

  const notify = (kind: 'ok' | 'err', msg: string) => {
    setBanner({ kind, msg });
    setTimeout(() => setBanner(null), 6000);
  };

  const refreshAll = async () => {
    try {
      const dashQs = new URLSearchParams();
      if (dashModule) dashQs.set('module_id', dashModule);
      if (dashRelease) dashQs.set('release_version', dashRelease);

      const [h, d, imps, comp, eps, envs, auths, tcs, scs, fnds] = await Promise.all([
        apiFetch<HealthStatus>('/health'),
        apiFetch<DashboardData>(`/dashboard?${dashQs.toString()}`),
        apiFetch<CollectionImport[]>('/imports'),
        apiFetch<DocComparison>('/imports/compare'),
        apiFetch<ApiEndpoint[]>('/endpoints'),
        apiFetch<EnvironmentConfig[]>('/environments'),
        apiFetch<AuthProfile[]>('/auth-profiles'),
        apiFetch<SecurityTestCase[]>('/test-cases'),
        apiFetch<ScanJob[]>('/scans'),
        apiFetch<VulnerabilityFinding[]>('/findings'),
      ]);
      setHealth(h);
      setDashboard(d);
      setImports(imps);
      setDocComparison(comp);
      setEndpoints(eps);
      setEnvironments(envs);
      if (envs.length && !envs.some((e) => e.id === scanEnvId)) setScanEnvId(envs[0].id);
      setAuthProfiles(auths);
      if (auths.length && !auths.some((a) => a.id === scanAuthId)) setScanAuthId(auths[0].id);
      setTestCases(tcs);
      setScans(scs);
      setFindings(fnds);
      if (selectedFinding) {
        const updated = fnds.find((f) => f.id === selectedFinding.id);
        if (updated) setSelectedFinding(updated);
      }
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Failed to load data from backend');
    }
  };

  useEffect(() => {
    setActorContext(role.toLowerCase().replace(/\s+/g, '-'), role);
  }, [role]);

  useEffect(() => {
    refreshAll();
  }, [dashModule, dashRelease]);

  // Poll while any scan is Running or Queued
  useEffect(() => {
    const active = scans.some((s) => s.status === 'Running' || s.status === 'Queued');
    if (!active) return;
    const t = setInterval(refreshAll, 1500);
    return () => clearInterval(t);
  }, [scans]);

  const handleLoadSample = async () => {
    setBusy(true);
    try {
      const res = await apiFetch<{ postman_endpoints: number; openapi_endpoints: number }>(
        `/imports/load-sample?project_name=${encodeURIComponent(projectName)}&release_version=${encodeURIComponent(releaseVersion)}`,
        { method: 'POST' },
      );
      notify('ok', `Loaded DigiPay sample: ${res.postman_endpoints} Postman + ${res.openapi_endpoints} OpenAPI endpoints.`);
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleUploadFile = async (kind: 'postman' | 'openapi', file: File | null) => {
    if (!file) return;
    setBusy(true);
    try {
      const fd = new FormData();
      fd.append('file', file);
      fd.append('project_name', projectName);
      fd.append('release_version', releaseVersion);
      const imp = await apiFetch<CollectionImport>(`/imports/${kind}`, { method: 'POST', body: fd });
      notify('ok', `Imported ${imp.source_name} (${imp.total_endpoints} endpoints).`);
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateTests = async (moduleId?: string) => {
    setBusy(true);
    try {
      const created = await apiFetch<SecurityTestCase[]>('/test-cases/generate', {
        method: 'POST',
        body: JSON.stringify({ module_id: moduleId || null }),
      });
      notify('ok', `Generated ${created.length} OWASP API Top 10 security test cases.`);
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleLaunchScan = async () => {
    setBusy(true);
    try {
      const job = await apiFetch<ScanJob>('/scans', {
        method: 'POST',
        body: JSON.stringify({
          project_name: projectName,
          release_version: releaseVersion,
          module_filter: scanModule || null,
          environment_id: scanEnvId,
          auth_profile_id: scanAuthId || null,
          scan_mode: scanMode,
          use_zap: useZap,
        }),
      });
      notify('ok', `Scan ${job.scan_code} started (${job.scan_mode} mode).`);
      setTab('scanner');
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleCancelScan = async (scanId: number) => {
    try {
      await apiFetch(`/scans/${scanId}/cancel`, { method: 'POST' });
      notify('ok', 'Scan cancellation requested.');
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    }
  };

  const handleUpdateFinding = async (findingId: number, patch: Record<string, string>) => {
    try {
      await apiFetch(`/findings/${findingId}`, { method: 'PATCH', body: JSON.stringify(patch) });
      notify('ok', 'Finding updated.');
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    }
  };

  const handleRetest = async (findingId: number) => {
    setBusy(true);
    try {
      const res = await apiFetch<{ passed: boolean; comparison_summary: string }>(`/findings/${findingId}/retest`, {
        method: 'POST',
        body: JSON.stringify({ environment_id: scanEnvId, auth_profile_id: scanAuthId || null }),
      });
      notify(res.passed ? 'ok' : 'err', res.comparison_summary);
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateEnv = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch('/environments', {
        method: 'POST',
        body: JSON.stringify({
          name: envName,
          base_url: envUrl,
          env_type: envType,
          is_authorized: true,
          is_production: envIsProd,
          rate_limit_rps: envRps,
        }),
      });
      setEnvName('');
      notify('ok', 'Environment saved.');
      await refreshAll();
    } catch (err) {
      notify('err', (err as Error).message);
    }
  };

  const handleApproveProd = async (envId: number) => {
    try {
      await apiFetch(`/environments/${envId}/approve-prod`, { method: 'POST' });
      notify('ok', 'Production environment approved by QA Lead/Admin.');
      await refreshAll();
    } catch (err) {
      notify('err', (err as Error).message);
    }
  };

  const handleCreateAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch('/auth-profiles', {
        method: 'POST',
        body: JSON.stringify({
          name: authName,
          auth_type: 'bearer',
          token: authToken,
          secondary_token: authSecondaryToken,
        }),
      });
      setAuthName('');
      setAuthToken('');
      setAuthSecondaryToken('');
      notify('ok', 'Encrypted auth profile stored.');
      await refreshAll();
    } catch (err) {
      notify('err', (err as Error).message);
    }
  };

  const filteredEndpoints = endpoints.filter((ep) => {
    if (epModuleFilter && ep.module_id !== epModuleFilter) return false;
    if (epMethodFilter && ep.method !== epMethodFilter) return false;
    if (epStatusFilter && ep.security_status !== epStatusFilter) return false;
    if (epSearch) {
      const s = epSearch.toLowerCase();
      if (!ep.api_name.toLowerCase().includes(s) && !ep.path_template.toLowerCase().includes(s)) return false;
    }
    return true;
  });

  const navItems: { id: Tab; label: string; icon: React.ReactNode }[] = [
    { id: 'dashboard', label: 'Dashboard', icon: <Activity size={16} /> },
    { id: 'import', label: 'Import & Doc Sync', icon: <Upload size={16} /> },
    { id: 'endpoints', label: 'API Inventory', icon: <FileCode2 size={16} /> },
    { id: 'auth', label: 'Auth & Environments', icon: <KeyRound size={16} /> },
    { id: 'tests', label: 'AI Test Cases', icon: <Sparkles size={16} /> },
    { id: 'scanner', label: 'Security Scanner', icon: <Play size={16} /> },
    { id: 'findings', label: 'Findings & Retest', icon: <AlertTriangle size={16} /> },
    { id: 'reports', label: 'Reports & Jenkins', icon: <Download size={16} /> },
  ];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <Shield size={24} color="#38bdf8" />
          <div>
            <div className="brand-title">DigiPay Security</div>
            <div className="brand-sub">API Security Agent v1.0</div>
          </div>
        </div>

        <nav className="nav-list">
          {navItems.map((item) => (
            <button
              key={item.id}
              className={`nav-btn ${tab === item.id ? 'active' : ''}`}
              onClick={() => setTab(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="card" style={{ marginTop: 'auto', padding: 12, fontSize: 12 }}>
          <div style={{ fontWeight: 600, marginBottom: 6 }}>Active Role (RBAC)</div>
          <select value={role} onChange={(e) => setRole(e.target.value as UserRole)} style={{ width: '100%' }}>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <div style={{ marginTop: 10, color: 'var(--muted)' }}>
            <div>DB: {health?.database || '...'}</div>
            <div>ZAP: {health?.zap.status || '...'}</div>
            <div>AI: {health?.ai_engine || '...'}</div>
          </div>
        </div>
      </aside>

      <main className="main">
        <div className="topbar">
          <div>
            <h1 style={{ margin: 0, fontSize: 22 }}>DigiPay API Security Agent</h1>
            <div style={{ color: 'var(--muted)', fontSize: 13 }}>
              Automated OWASP API Top 10 assessment, evidence validation, retesting &amp; compliance reporting
            </div>
          </div>
          <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
            <button className="btn" onClick={handleLoadSample} disabled={busy}>
              <Sparkles size={15} /> Load DigiPay Sample
            </button>
            <button className="btn" onClick={refreshAll}>
              <RefreshCw size={15} /> Refresh
            </button>
          </div>
        </div>

        {banner && (
          <div className={banner.kind === 'ok' ? 'banner-ok' : 'banner-error'}>{banner.msg}</div>
        )}

        {tab === 'dashboard' && dashboard && (
          <>
            <div className="card" style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
              <strong>Dashboard Filters:</strong>
              <select value={dashModule} onChange={(e) => setDashModule(e.target.value)}>
                <option value="">All DigiPay Modules</option>
                <option value="MOD-01">MOD-01 User Onboarding</option>
                <option value="MOD-02">MOD-02 Top-up Wallet</option>
                <option value="MOD-03">MOD-03 Transfer</option>
                <option value="MOD-04">MOD-04 Payout</option>
                <option value="MOD-05">MOD-05 Payment Request</option>
                <option value="MOD-06">MOD-06 Transaction History</option>
                <option value="MOD-07">MOD-07 KYC</option>
              </select>
              <input
                placeholder="Release filter (e.g. v1.0.0)"
                value={dashRelease}
                onChange={(e) => setDashRelease(e.target.value)}
              />
            </div>

            <div className="grid-4">
              <div className="card"><div className="kpi-label">APIs Discovered / Tested</div><div className="kpi-value">{dashboard.total_apis_discovered} / {dashboard.total_apis_tested}</div></div>
              <div className="card"><div className="kpi-label">Test Cases (Exec / Gen)</div><div className="kpi-value">{dashboard.total_test_cases_executed} / {dashboard.total_test_cases_generated}</div></div>
              <div className="card"><div className="kpi-label">Passed / Failed Cases</div><div className="kpi-value" style={{ color: '#38bdf8' }}>{dashboard.passed_test_cases} / {dashboard.failed_test_cases}</div></div>
              <div className="card"><div className="kpi-label">Pending / Resolved Findings</div><div className="kpi-value">{dashboard.pending_findings} / {dashboard.resolved_findings}</div></div>
            </div>

            <div className="grid-4">
              <div className="card"><div className="kpi-label">Critical</div><div className="kpi-value" style={{ color: 'var(--critical)' }}>{dashboard.critical_vulnerabilities}</div></div>
              <div className="card"><div className="kpi-label">High</div><div className="kpi-value" style={{ color: 'var(--high)' }}>{dashboard.high_vulnerabilities}</div></div>
              <div className="card"><div className="kpi-label">Medium / Low</div><div className="kpi-value" style={{ color: 'var(--medium)' }}>{dashboard.medium_vulnerabilities} / {dashboard.low_vulnerabilities}</div></div>
              <div className="card"><div className="kpi-label">Retests (Pass / Fail)</div><div className="kpi-value" style={{ color: 'var(--low)' }}>{dashboard.retest_passed} / {dashboard.retest_failed}</div></div>
            </div>

            <div className="card">
              <h3 style={{ marginTop: 0 }}>Module-wise Security Coverage</h3>
              <table>
                <thead>
                  <tr><th>Module</th><th>Discovered APIs</th><th>Tested APIs</th><th>Open Findings</th><th>Coverage</th></tr>
                </thead>
                <tbody>
                  {dashboard.module_coverage.map((m) => (
                    <tr key={m.module_id}>
                      <td><strong>{m.module_id}</strong> — {m.module_name}</td>
                      <td>{m.total_apis}</td>
                      <td>{m.tested_apis}</td>
                      <td>{m.open_findings}</td>
                      <td style={{ minWidth: 160 }}>
                        <div style={{ fontSize: 12, marginBottom: 4 }}>{m.coverage_pct}%</div>
                        <div className="progress-bar"><div className="progress-fill" style={{ width: `${m.coverage_pct}%` }} /></div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === 'import' && (
          <>
            <div className="grid-2">
              <div className="card">
                <h3 style={{ marginTop: 0 }}>FR-001: Import Postman Collection (v2.1.0 JSON)</h3>
                <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
                  <input value={projectName} onChange={(e) => setProjectName(e.target.value)} placeholder="Project" />
                  <input value={releaseVersion} onChange={(e) => setReleaseVersion(e.target.value)} placeholder="Release" />
                </div>
                <input type="file" accept=".json" onChange={(e) => handleUploadFile('postman', e.target.files?.[0] || null)} />
              </div>
              <div className="card">
                <h3 style={{ marginTop: 0 }}>FR-002: Import Swagger / OpenAPI (JSON / YAML)</h3>
                <p style={{ color: 'var(--muted)', fontSize: 13 }}>Automatically compares documented schemas against imported Postman endpoints.</p>
                <input type="file" accept=".json,.yaml,.yml" onChange={(e) => handleUploadFile('openapi', e.target.files?.[0] || null)} />
              </div>
            </div>

            {docComparison?.ready && (
              <div className="card">
                <h3 style={{ marginTop: 0 }}>Postman vs OpenAPI Comparison ({docComparison.postman_source} vs {docComparison.openapi_source})</h3>
                <div className="grid-4">
                  <div><strong>Matched:</strong> {docComparison.matched_count}</div>
                  <div><strong>Missing in OpenAPI:</strong> {docComparison.missing_in_openapi_count}</div>
                  <div><strong>Missing in Postman:</strong> {docComparison.missing_in_postman_count}</div>
                  <div><strong>Inconsistencies:</strong> {docComparison.inconsistency_count}</div>
                </div>
                {(docComparison.missing_in_openapi?.length || 0) > 0 && (
                  <div style={{ marginTop: 10 }}>
                    <strong>Undocumented in OpenAPI:</strong>
                    <ul>{docComparison.missing_in_openapi!.map((m, i) => <li key={i}>{m.method} {m.path} ({m.api_name})</li>)}</ul>
                  </div>
                )}
                {(docComparison.inconsistencies?.length || 0) > 0 && (
                  <div style={{ marginTop: 10 }}>
                    <strong>Inconsistencies:</strong>
                    <ul>{docComparison.inconsistencies!.map((c, i) => <li key={i}>{c.method} {c.path}: {c.issue}</li>)}</ul>
                  </div>
                )}
              </div>
            )}

            <div className="card">
              <h3 style={{ marginTop: 0 }}>Import History</h3>
              <table>
                <thead><tr><th>Source</th><th>Type</th><th>Format</th><th>Endpoints</th><th>Warnings</th><th>Imported By</th></tr></thead>
                <tbody>
                  {imports.map((imp) => (
                    <tr key={imp.id}>
                      <td>{imp.source_name}</td>
                      <td>{imp.source_type}</td>
                      <td>{imp.format_version}</td>
                      <td>{imp.total_endpoints}</td>
                      <td>{imp.warnings.length ? imp.warnings.join('; ') : 'None'}</td>
                      <td>{imp.imported_by}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === 'endpoints' && (
          <div className="card">
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 14 }}>
              <input placeholder="Search API name or path..." value={epSearch} onChange={(e) => setEpSearch(e.target.value)} />
              <select value={epModuleFilter} onChange={(e) => setEpModuleFilter(e.target.value)}>
                <option value="">All Modules</option>
                <option value="MOD-01">MOD-01 User Onboarding</option>
                <option value="MOD-02">MOD-02 Top-up Wallet</option>
                <option value="MOD-03">MOD-03 Transfer</option>
                <option value="MOD-04">MOD-04 Payout</option>
                <option value="MOD-05">MOD-05 Payment Request</option>
                <option value="MOD-06">MOD-06 Transaction History</option>
                <option value="MOD-07">MOD-07 KYC</option>
              </select>
              <select value={epMethodFilter} onChange={(e) => setEpMethodFilter(e.target.value)}>
                <option value="">All Methods</option>
                <option value="GET">GET</option><option value="POST">POST</option>
                <option value="PUT">PUT</option><option value="PATCH">PATCH</option><option value="DELETE">DELETE</option>
              </select>
              <select value={epStatusFilter} onChange={(e) => setEpStatusFilter(e.target.value)}>
                <option value="">All Security Statuses</option>
                <option value="Not Tested">Not Tested</option>
                <option value="Passed">Passed</option>
                <option value="Failed">Failed</option>
              </select>
            </div>
            <table>
              <thead>
                <tr><th>ID</th><th>Module</th><th>API Name</th><th>Method</th><th>Path</th><th>Auth</th><th>Doc Sync</th><th>Security</th><th>Scan</th></tr>
              </thead>
              <tbody>
                {filteredEndpoints.map((ep) => (
                  <tr key={ep.id} onClick={() => setSelectedEndpoint(ep)} style={{ cursor: 'pointer' }}>
                    <td>{ep.endpoint_code}</td>
                    <td>{ep.module_id}</td>
                    <td>{ep.api_name} {ep.has_scripts && <span className="badge sev-Medium">Script Flag</span>}</td>
                    <td><strong>{ep.method}</strong></td>
                    <td><code>{ep.path_template}</code></td>
                    <td>{ep.auth_type}</td>
                    <td>{ep.doc_status}</td>
                    <td><span className={`badge ${ep.security_status === 'Failed' ? 'sev-Critical' : ep.security_status === 'Passed' ? 'sev-Low' : 'sev-Informational'}`}>{ep.security_status}</span></td>
                    <td>{ep.scan_status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {selectedEndpoint && (
              <div className="card" style={{ marginTop: 16 }}>
                <h4 style={{ marginTop: 0 }}>{selectedEndpoint.method} {selectedEndpoint.path_template} — Details</h4>
                {selectedEndpoint.script_warnings.length > 0 && (
                  <div className="banner-error">Script / Dynamic Variable Warnings: {selectedEndpoint.script_warnings.join(' | ')}</div>
                )}
                <div className="code-block">{JSON.stringify({ headers: selectedEndpoint.headers, query_params: selectedEndpoint.query_params, path_params: selectedEndpoint.path_params, request_body: selectedEndpoint.request_body }, null, 2)}</div>
              </div>
            )}
          </div>
        )}

        {tab === 'auth' && (
          <div className="grid-2">
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Authorized Target Environments</h3>
              <form onSubmit={handleCreateEnv} style={{ display: 'grid', gap: 8, marginBottom: 14 }}>
                <input required placeholder="Environment name (e.g. UAT Payment Gateway)" value={envName} onChange={(e) => setEnvName(e.target.value)} />
                <input required placeholder="Base URL" value={envUrl} onChange={(e) => setEnvUrl(e.target.value)} />
                <div style={{ display: 'flex', gap: 8 }}>
                  <select value={envType} onChange={(e) => setEnvType(e.target.value)}>
                    <option value="QA">QA</option><option value="UAT">UAT</option><option value="Staging">Staging</option><option value="Production">Production</option>
                  </select>
                  <input type="number" min={1} max={50} value={envRps} onChange={(e) => setEnvRps(Number(e.target.value))} title="Rate limit RPS" />
                  <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                    <input type="checkbox" checked={envIsProd} onChange={(e) => setEnvIsProd(e.target.checked)} /> Production
                  </label>
                </div>
                <button className="btn btn-primary" type="submit">Register Environment</button>
              </form>
              <table>
                <thead><tr><th>Name</th><th>URL</th><th>Type</th><th>RPS</th><th>Gate</th></tr></thead>
                <tbody>
                  {environments.map((env) => (
                    <tr key={env.id}>
                      <td>{env.name}</td>
                      <td><code>{env.base_url}</code></td>
                      <td>{env.env_type}</td>
                      <td>{env.rate_limit_rps}/s</td>
                      <td>
                        {env.is_production && !env.prod_approved ? (
                          <button className="btn" onClick={() => handleApproveProd(env.id)}>Approve Prod</button>
                        ) : (
                          <span className="badge sev-Low">Authorized</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="card">
              <h3 style={{ marginTop: 0 }}>Encrypted Auth Vault (FR-004 / NFR-003)</h3>
              <form onSubmit={handleCreateAuth} style={{ display: 'grid', gap: 8, marginBottom: 14 }}>
                <input required placeholder="Profile name" value={authName} onChange={(e) => setAuthName(e.target.value)} />
                <input required type="password" placeholder="Primary test token (encrypted at rest)" value={authToken} onChange={(e) => setAuthToken(e.target.value)} />
                <input type="password" placeholder="Secondary test user token (for BOLA/BFLA)" value={authSecondaryToken} onChange={(e) => setAuthSecondaryToken(e.target.value)} />
                <button className="btn btn-primary" type="submit">Save Encrypted Profile</button>
              </form>
              <table>
                <thead><tr><th>Profile</th><th>Type</th><th>Primary Masked</th><th>Secondary Masked</th></tr></thead>
                <tbody>
                  {authProfiles.map((a) => (
                    <tr key={a.id}>
                      <td>{a.name}</td>
                      <td>{a.auth_type}</td>
                      <td><code>{a.masked_token}</code></td>
                      <td><code>{a.masked_secondary_token}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'tests' && (
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
              <div>
                <h3 style={{ margin: 0 }}>OWASP API Top 10 Security Test Cases (FR-005)</h3>
                <div style={{ fontSize: 12, color: 'var(--muted)' }}>Clearly separates Generated vs Executed vs QA Verified cases.</div>
              </div>
              <button className="btn btn-primary" onClick={() => handleGenerateTests(epModuleFilter || undefined)} disabled={busy}>
                <Sparkles size={15} /> Generate AI Test Cases
              </button>
            </div>
            <table>
              <thead>
                <tr><th>ID</th><th>API</th><th>OWASP Category</th><th>Scenario</th><th>Risk</th><th>State</th><th>Verified</th></tr>
              </thead>
              <tbody>
                {testCases.map((tc) => (
                  <tr key={tc.id}>
                    <td>{tc.test_case_code}</td>
                    <td>{tc.api_name}</td>
                    <td>{tc.security_category}</td>
                    <td>{tc.test_scenario}</td>
                    <td><span className={`badge sev-${tc.risk_level}`}>{tc.risk_level}</span></td>
                    <td>{tc.is_executed ? `Executed (${tc.execution_status})` : 'Generated (Not Executed)'}</td>
                    <td>
                      <button
                        className="btn"
                        onClick={async () => {
                          await apiFetch(`/test-cases/${tc.id}`, { method: 'PATCH', body: JSON.stringify({ is_verified: !tc.is_verified }) });
                          await refreshAll();
                        }}
                      >
                        {tc.is_verified ? <CheckCircle2 size={14} color="#22c55e" /> : 'Verify'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'scanner' && (
          <>
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Launch Controlled Security Scan (FR-006 / Section 9)</h3>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                <select value={scanEnvId} onChange={(e) => setScanEnvId(Number(e.target.value))}>
                  {environments.map((env) => <option key={env.id} value={env.id}>{env.name} ({env.env_type})</option>)}
                </select>
                <select value={scanAuthId} onChange={(e) => setScanAuthId(Number(e.target.value))}>
                  {authProfiles.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                </select>
                <select value={scanModule} onChange={(e) => setScanModule(e.target.value)}>
                  <option value="">All Modules</option>
                  <option value="MOD-01">MOD-01 User Onboarding</option>
                  <option value="MOD-02">MOD-02 Top-up Wallet</option>
                  <option value="MOD-03">MOD-03 Transfer</option>
                  <option value="MOD-04">MOD-04 Payout</option>
                  <option value="MOD-07">MOD-07 KYC</option>
                </select>
                <select value={scanMode} onChange={(e) => setScanMode(e.target.value as 'active' | 'passive')}>
                  <option value="active">Active Scan (Safe Limits)</option>
                  <option value="passive">Passive Scan Only</option>
                </select>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
                  <input type="checkbox" checked={useZap} onChange={(e) => setUseZap(e.target.checked)} /> Include OWASP ZAP Probe
                </label>
                <button className="btn btn-primary" onClick={handleLaunchScan} disabled={busy}>
                  <Play size={15} /> Start Approved Scan
                </button>
              </div>
            </div>

            <div className="card">
              <h3 style={{ marginTop: 0 }}>Scan Execution History</h3>
              <table>
                <thead><tr><th>Scan ID</th><th>Mode</th><th>Status</th><th>Progress</th><th>Findings</th><th>Started By</th><th>Action</th></tr></thead>
                <tbody>
                  {scans.map((s) => (
                    <tr key={s.id}>
                      <td>{s.scan_code}</td>
                      <td>{s.scan_mode}</td>
                      <td>{s.status}</td>
                      <td>{s.completed_checks} / {s.total_checks}</td>
                      <td>{s.findings_count}</td>
                      <td>{s.started_by}</td>
                      <td>
                        {(s.status === 'Running' || s.status === 'Queued') && (
                          <button className="btn btn-danger" onClick={() => handleCancelScan(s.id)}>
                            <Square size={13} /> Stop Scan
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {scans[0]?.execution_log?.length > 0 && (
                <div className="code-block" style={{ marginTop: 12 }}>
                  {scans[0].execution_log.join('\n')}
                </div>
              )}
            </div>
          </>
        )}

        {tab === 'findings' && (
          <div className="grid-2">
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Vulnerability Findings ({findings.length})</h3>
              <table>
                <thead><tr><th>ID</th><th>Severity</th><th>CVSS</th><th>Endpoint</th><th>Validation</th><th>Lifecycle</th></tr></thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id} onClick={() => setSelectedFinding(f)} style={{ cursor: 'pointer' }}>
                      <td>{f.vuln_code}</td>
                      <td><span className={`badge sev-${f.severity}`}>{f.severity}</span></td>
                      <td>{f.cvss_score}</td>
                      <td><strong>{f.http_method}</strong> <code>{f.api_endpoint}</code></td>
                      <td>{f.validation_status}</td>
                      <td>{f.lifecycle_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="card">
              {selectedFinding ? (
                <>
                  <h3 style={{ marginTop: 0 }}>{selectedFinding.vuln_code}: {selectedFinding.title}</h3>
                  <p style={{ fontSize: 13 }}>{selectedFinding.description}</p>
                  <p style={{ fontSize: 13 }}><strong>Business Impact:</strong> {selectedFinding.risk_business_impact}</p>
                  <p style={{ fontSize: 13 }}><strong>AI Analysis:</strong> {selectedFinding.ai_analysis}</p>
                  <p style={{ fontSize: 13 }}><strong>Remediation:</strong> {selectedFinding.recommended_remediation}</p>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
                    <select
                      value={selectedFinding.validation_status}
                      onChange={(e) => handleUpdateFinding(selectedFinding.id, { validation_status: e.target.value })}
                    >
                      <option value="Potential">Potential</option>
                      <option value="Confirmed">Confirmed</option>
                      <option value="False Positive">False Positive</option>
                    </select>
                    <select
                      value={selectedFinding.lifecycle_status}
                      onChange={(e) => handleUpdateFinding(selectedFinding.id, { lifecycle_status: e.target.value })}
                    >
                      {LIFECYCLE_STATES.map((st) => <option key={st} value={st}>{st}</option>)}
                    </select>
                    <button className="btn btn-primary" onClick={() => handleRetest(selectedFinding.id)} disabled={busy}>
                      <RefreshCw size={14} /> Retest Finding
                    </button>
                  </div>
                  <div style={{ fontWeight: 600, fontSize: 12, marginBottom: 6 }}>Masked Evidence (NFR-007):</div>
                  <div className="code-block">{JSON.stringify(selectedFinding.evidence, null, 2)}</div>
                  {selectedFinding.retests?.length > 0 && (
                    <div style={{ marginTop: 12 }}>
                      <div style={{ fontWeight: 600, fontSize: 12 }}>Retest History:</div>
                      <ul>
                        {selectedFinding.retests.map((r) => (
                          <li key={r.id} style={{ fontSize: 12 }}>
                            [{r.previous_status} → {r.new_status}] {r.comparison_summary}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </>
              ) : (
                <div style={{ color: 'var(--muted)' }}>Select a vulnerability finding to inspect masked evidence, validate status, or retest.</div>
              )}
            </div>
          </div>
        )}

        {tab === 'reports' && (
          <div className="card">
            <h3 style={{ marginTop: 0 }}>FR-010: Security Assessment Reports &amp; Jenkins CI/CD</h3>
            <p style={{ color: 'var(--muted)', fontSize: 13 }}>
              Exports include all 12 SRS sections with masked authentication tokens and credentials.
            </p>
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 20 }}>
              <button className="btn btn-primary" onClick={() => downloadReport('xlsx')}><Download size={15} /> Export Excel (.xlsx)</button>
              <button className="btn btn-primary" onClick={() => downloadReport('html')}><Download size={15} /> Export HTML (.html)</button>
              <button className="btn" onClick={() => downloadReport('csv')}><Download size={15} /> Export CSV (.csv)</button>
              <button className="btn" onClick={() => downloadReport('json')}><Download size={15} /> Export JSON (.json)</button>
            </div>
            <h4>Jenkins Pipeline Automation (Section 8.4)</h4>
            <div className="code-block">
              {`python scripts/jenkins_scan.py --api-url http://127.0.0.1:8082 --env-id 1 --module MOD-01 --fail-on-critical 1 --report-dir reports`}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
