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
  Sun,
  Moon,
  Sparkles,
  Square,
  Upload,
} from 'lucide-react';
import { apiFetch, downloadReport, getActorHeaders, setActorContext } from './api';
import type {
  ApiEndpoint,
  AuthProfile,
  AuthMapping,
  CollectionImport,
  DashboardData,
  DocComparison,
  EnvironmentConfig,
  HealthStatus,
  RecordedApi,
  RecordedPage,
  RecordingSession,
  ScanJob,
  SecurityTestCase,
  UserRole,
  VulnerabilityFinding,
} from './types';

type Tab = 'dashboard' | 'import' | 'endpoints' | 'auth' | 'tests' | 'recording' | 'scanner' | 'findings' | 'reports';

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
  const [authMappings, setAuthMappings] = useState<AuthMapping[]>([]);
  const [testCases, setTestCases] = useState<SecurityTestCase[]>([]);
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [findings, setFindings] = useState<VulnerabilityFinding[]>([]);
  const [recordingSessions, setRecordingSessions] = useState<RecordingSession[]>([]);
  const [recordingSession, setRecordingSession] = useState<RecordingSession | null>(null);
  const [recordingScan, setRecordingScan] = useState<ScanJob | null>(null);
  const [recordedPages, setRecordedPages] = useState<RecordedPage[]>([]);
  const [recordedApis, setRecordedApis] = useState<RecordedApi[]>([]);

  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(null);
  const [busy, setBusy] = useState(false);

  // Filters
  const [dashModule, setDashModule] = useState('');
  const [dashRelease, setDashRelease] = useState('');
  const [dashCollection, setDashCollection] = useState('');
  const [dashMethod, setDashMethod] = useState('');
  const [dashScanStatus, setDashScanStatus] = useState('');
  const [dashDate, setDashDate] = useState('');
  const [theme, setTheme] = useState<'dark' | 'light'>(
    () => (localStorage.getItem('digipay-theme') === 'light' ? 'light' : 'dark'),
  );
  const [epModuleFilter, setEpModuleFilter] = useState('');
  const [epMethodFilter, setEpMethodFilter] = useState('');
  const [epStatusFilter, setEpStatusFilter] = useState('');
  const [epCollectionFilter, setEpCollectionFilter] = useState('');
  const [epAuthFilter, setEpAuthFilter] = useState('');
  const [epScanFilter, setEpScanFilter] = useState('');
  const [epSearch, setEpSearch] = useState('');
  const [tcCollectionFilter, setTcCollectionFilter] = useState('');
  const [tcModuleFilter, setTcModuleFilter] = useState('');
  const [tcCategoryFilter, setTcCategoryFilter] = useState('');
  const [tcVerificationFilter, setTcVerificationFilter] = useState('');
  const [tcRiskFilter, setTcRiskFilter] = useState('');
  const [findingCollectionFilter, setFindingCollectionFilter] = useState('');
  const [findingModuleFilter, setFindingModuleFilter] = useState('');
  const [findingScanFilter, setFindingScanFilter] = useState('');
  const [findingSeverityFilter, setFindingSeverityFilter] = useState('');
  const [gateCritical, setGateCritical] = useState(1);
  const [gateHigh, setGateHigh] = useState(5);
  const [selectedEndpoint, setSelectedEndpoint] = useState<ApiEndpoint | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<VulnerabilityFinding | null>(null);
  const [selectedTestCase, setSelectedTestCase] = useState<SecurityTestCase | null>(null);

  // Import state
  const [projectName, setProjectName] = useState('DigiPay Core');
  const [releaseVersion, setReleaseVersion] = useState('v1.0.0');
  const [importMode, setImportMode] = useState<'update' | 'separate'>('update');

  // Scan launch state
  const [scanEnvId, setScanEnvId] = useState<number>(1);
  const [scanAuthId, setScanAuthId] = useState<number>(1);
  const [scanMode, setScanMode] = useState<'active' | 'passive'>('active');
  const [scanModule, setScanModule] = useState('');
  const [useZap, setUseZap] = useState(false);
  const [scanCollection, setScanCollection] = useState('');
  const [scanEndpoint, setScanEndpoint] = useState('');
  const [scanApproved, setScanApproved] = useState(false);
  const [scanCategories, setScanCategories] = useState<string[]>([
    'Authentication',
    'Authorization',
    'Input Validation',
    'API Configuration',
    'Sensitive Data',
    'Rate Limiting',
    'Business Logic',
  ]);

  // Web Application Recording state
  const [recordingUrl, setRecordingUrl] = useState('');
  const [recordingName, setRecordingName] = useState('');
  const [recordingEnvironment, setRecordingEnvironment] = useState<'Development' | 'QA' | 'UAT' | 'PROD'>('QA');
  const [recordingConsent, setRecordingConsent] = useState(false);

  // New Env / Auth forms
  const [envName, setEnvName] = useState('');
  const [envUrl, setEnvUrl] = useState('http://127.0.0.1:8010');
  const [envType, setEnvType] = useState('QA');
  const [envIsProd, setEnvIsProd] = useState(false);
  const [envRps, setEnvRps] = useState(5);

  const [authName, setAuthName] = useState('');
  const [authType, setAuthType] = useState('bearer');
  const [authToken, setAuthToken] = useState('');
  const [authSecondaryToken, setAuthSecondaryToken] = useState('');

  const notify = (kind: 'ok' | 'err', msg: string) => {
    setBanner({ kind, msg });
    setTimeout(() => setBanner(null), 6000);
  };

  const refreshAll = async () => {
    try {
      const dashQs = new URLSearchParams();
      if (dashCollection) dashQs.set('import_id', dashCollection);
      if (dashModule) dashQs.set('module_id', dashModule);
      if (dashRelease) dashQs.set('release_version', dashRelease);
      if (dashMethod) dashQs.set('method', dashMethod);
      if (dashScanStatus) dashQs.set('scan_status', dashScanStatus);
      if (dashDate) dashQs.set('from_date', dashDate);

      const [h, d, imps, comp, eps, envs, auths, mappings, tcs, scs, fnds, recordings] = await Promise.all([
        apiFetch<HealthStatus>('/health'),
        apiFetch<DashboardData>(`/dashboard?${dashQs.toString()}`),
        apiFetch<CollectionImport[]>('/imports'),
        apiFetch<DocComparison>('/imports/compare'),
        apiFetch<ApiEndpoint[]>('/endpoints'),
        apiFetch<EnvironmentConfig[]>('/environments'),
        apiFetch<AuthProfile[]>('/auth-profiles'),
        apiFetch<AuthMapping[]>('/auth-mappings'),
        apiFetch<SecurityTestCase[]>('/test-cases'),
        apiFetch<ScanJob[]>('/scans'),
        apiFetch<VulnerabilityFinding[]>('/findings'),
        apiFetch<RecordingSession[]>('/recording-sessions'),
      ]);
      setHealth(h);
      setDashboard(d);
      setImports(imps);
      setDocComparison(comp);
      setEndpoints(eps);
      setEnvironments(envs);
      if (envs.length && !envs.some((e) => e.id === scanEnvId)) setScanEnvId(envs[0].id);
      setAuthProfiles(auths);
      setAuthMappings(mappings);
      if (auths.length && !auths.some((a) => a.id === scanAuthId)) setScanAuthId(auths[0].id);
      setTestCases(tcs);
      setScans(scs);
      setFindings(fnds);
      setRecordingSessions(recordings);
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
    document.documentElement.dataset.theme = theme;
    localStorage.setItem('digipay-theme', theme);
  }, [theme]);

  useEffect(() => {
    refreshAll();
  }, [dashCollection, dashModule, dashRelease, dashMethod, dashScanStatus, dashDate]);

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
      fd.append('import_mode', importMode);
      const imp = await apiFetch<CollectionImport>(`/imports/${kind}`, { method: 'POST', body: fd });
      notify('ok', `Imported ${imp.source_name} (${imp.total_endpoints} endpoints).`);
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateTests = async (moduleId?: string, collectionId?: string) => {
    setBusy(true);
    try {
      const created = await apiFetch<SecurityTestCase[]>('/test-cases/generate', {
        method: 'POST',
        body: JSON.stringify({
          module_id: moduleId || null,
          collection_id: collectionId ? Number(collectionId) : null,
        }),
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
          collection_id: scanCollection ? Number(scanCollection) : null,
          endpoint_ids: scanEndpoint ? [Number(scanEndpoint)] : null,
          security_categories: scanCategories,
          approved: scanApproved,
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

  const loadRecordingDetails = async (sessionId: number) => {
    const [session, pages, apis] = await Promise.all([
      apiFetch<RecordingSession>(`/recording-sessions/${sessionId}`),
      apiFetch<RecordedPage[]>(`/recording-sessions/${sessionId}/pages`),
      apiFetch<RecordedApi[]>(`/recording-sessions/${sessionId}/apis`),
    ]);
    setRecordingSession(session);
    setRecordedPages(pages);
    setRecordedApis(apis);
  };

  const handleStartRecording = async () => {
    if (!recordingConsent) {
      notify('err', 'Confirm recording consent and authorized scope before starting.');
      return;
    }
    setBusy(true);
    try {
      const session = await apiFetch<RecordingSession>('/recording-sessions', {
        method: 'POST',
        body: JSON.stringify({
          application_url: recordingUrl,
          application_name: recordingName,
          environment: recordingEnvironment,
          consent_confirmed: true,
          authorized_scope_confirmed: true,
        }),
      });
      setRecordingSession(session);
      setRecordedPages([]);
      setRecordedApis([]);
      notify('ok', `Recording ${session.recording_code} started in a controlled browser. Navigate only within the authorized target.`);
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleStopRecording = async () => {
    if (!recordingSession) return;
    setBusy(true);
    try {
      const stopped = await apiFetch<RecordingSession>(`/recording-sessions/${recordingSession.id}/stop`, {
        method: 'POST',
      });
      setRecordingSession(stopped);
      await loadRecordingDetails(stopped.id);
      await refreshAll();
      notify('ok', `Recording ${stopped.recording_code} stopped.`);
    } catch (e) {
      notify('err', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleRecordingScan = async () => {
    if (!recordingSession) return;
    setBusy(true);
    try {
      const scan = await apiFetch<ScanJob>(`/recording-sessions/${recordingSession.id}/scan`, {
        method: 'POST',
        body: JSON.stringify({
          scan_mode: 'passive',
          approved: false,
          security_categories: scanCategories,
        }),
      });
      setRecordingScan(scan);
      notify('ok', `Passive scan ${scan.scan_code} started for the approved recording scope.`);
      await refreshAll();
    } catch (e) {
      notify('err', (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (recordingSession?.status !== 'Recording') return;
    const interval = setInterval(() => {
      loadRecordingDetails(recordingSession.id).catch(() => undefined);
    }, 2000);
    return () => clearInterval(interval);
  }, [recordingSession?.id, recordingSession?.status]);

  const handleExportRecordingReport = async (fmt: 'pdf' | 'docx') => {
    if (!recordingScan) return;
    try {
      const res = await fetch(`/api/scans/${recordingScan.id}/export?fmt=${fmt}`, {
        headers: getActorHeaders(),
      });
      if (!res.ok) throw new Error(`Failed to export ${fmt.toUpperCase()} report`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `${recordingScan.scan_code}_security_report.${fmt}`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      notify('err', (e as Error).message);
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
          auth_type: authType,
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

  const filteredTestCases = testCases.filter((tc) => {
    const ep = endpoints.find((endpoint) => endpoint.id === tc.endpoint_id);
    if (tcCollectionFilter && ep?.import_id.toString() !== tcCollectionFilter) return false;
    if (tcModuleFilter && ep?.module_id !== tcModuleFilter) return false;
    if (tcCategoryFilter && tc.security_category !== tcCategoryFilter) return false;
    if (tcVerificationFilter && tc.verification_status !== tcVerificationFilter) return false;
    if (tcRiskFilter && tc.risk_level !== tcRiskFilter) return false;
    return true;
  });

  const handleExportTestCases = async (fmt: 'xlsx' | 'csv' | 'pdf') => {
    const params = new URLSearchParams({ fmt });
    if (tcCollectionFilter) params.set('collection_id', tcCollectionFilter);
    if (tcModuleFilter) params.set('module_id', tcModuleFilter);
    if (tcCategoryFilter) params.set('security_category', tcCategoryFilter);
    if (tcVerificationFilter) params.set('verification_status', tcVerificationFilter);
    if (tcRiskFilter) params.set('risk_level', tcRiskFilter);
    const res = await fetch(`${'/api'}/test-cases/export?${params.toString()}`, { headers: getActorHeaders() });
    if (!res.ok) throw new Error(`Failed to export ${fmt.toUpperCase()}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `digipay_security_test_cases.${fmt}`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const filteredFindings = findings.filter((finding) => {
    if (findingModuleFilter && finding.module_id !== findingModuleFilter) return false;
    if (findingSeverityFilter && finding.severity !== findingSeverityFilter) return false;
    if (findingScanFilter && finding.scan_id.toString() !== findingScanFilter) return false;
    if (findingCollectionFilter && finding.collection_name !== findingCollectionFilter) return false;
    return true;
  });

  const handleExportFindings = async (fmt: 'xlsx' | 'csv' | 'pdf') => {
    const params = new URLSearchParams({ fmt });
    const selectedImport = imports.find((imp) => imp.source_name === findingCollectionFilter);
    if (selectedImport) params.set('collection_id', selectedImport.id.toString());
    if (findingModuleFilter) params.set('module_id', findingModuleFilter);
    if (findingScanFilter) params.set('scan_id', findingScanFilter);
    if (findingSeverityFilter) params.set('severity', findingSeverityFilter);
    const res = await fetch(`/api/findings/export?${params.toString()}`, { headers: getActorHeaders() });
    if (!res.ok) throw new Error(`Failed to export ${fmt.toUpperCase()} findings`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `digipay_vulnerability_findings.${fmt}`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const filteredEndpoints = endpoints.filter((ep) => {
    if (epCollectionFilter && ep.import_id.toString() !== epCollectionFilter) return false;
    if (epModuleFilter && ep.module_id !== epModuleFilter) return false;
    if (epMethodFilter && ep.method !== epMethodFilter) return false;
    if (epStatusFilter && ep.security_status !== epStatusFilter) return false;
    if (epAuthFilter && ep.auth_type !== epAuthFilter) return false;
    if (epScanFilter && ep.scan_status !== epScanFilter) return false;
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
    { id: 'recording', label: 'Web Application Recording', icon: <Activity size={16} /> },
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
            <button className="btn" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')} title="Toggle Light/Dark theme">
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
              {theme === 'dark' ? 'Light' : 'Dark'}
            </button>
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
              <select value={dashCollection} onChange={(e) => setDashCollection(e.target.value)}>
                <option value="">All Imported Collections</option>
                {[...imports].sort((a, b) => b.id - a.id).map((imp) => (
                  <option key={imp.id} value={imp.id}>{imp.source_name}</option>
                ))}
              </select>
              <select value={dashModule} onChange={(e) => setDashModule(e.target.value)}>
                <option value="">All Imported Modules</option>
                {[...new Map(endpoints.map((ep) => [ep.module_id, ep])).values()].sort((a, b) => a.module_name.localeCompare(b.module_name)).map((ep) => (
                  <option key={ep.module_id} value={ep.module_id}>{ep.module_name}</option>
                ))}
              </select>
              <input
                placeholder="Release filter (e.g. v1.0.0)"
                value={dashRelease}
                onChange={(e) => setDashRelease(e.target.value)}
              />
              <select value={dashMethod} onChange={(e) => setDashMethod(e.target.value)}>
                <option value="">All Methods</option>
                {[...new Set(endpoints.map((ep) => ep.method))].sort().map((method) => (
                  <option key={method} value={method}>{method}</option>
                ))}
              </select>
              <select value={dashScanStatus} onChange={(e) => setDashScanStatus(e.target.value)}>
                <option value="">All Scan Statuses</option>
                <option value="Pending">Pending</option>
                <option value="In Progress">In Progress</option>
                <option value="Completed">Completed</option>
              </select>
              <input type="date" value={dashDate} onChange={(e) => setDashDate(e.target.value)} title="Testing date" />
            </div>

            <div className="grid-4">
              <div className="card"><div className="kpi-label">Imported Collections</div><div className="kpi-value">{dashboard.total_imported_collections}</div></div>
              <div className="card"><div className="kpi-label">API Modules</div><div className="kpi-value">{dashboard.total_api_modules}</div></div>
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
                  <select value={importMode} onChange={(e) => setImportMode(e.target.value as 'update' | 'separate')}>
                    <option value="update">Update existing collection</option>
                    <option value="separate">Import as separate collection</option>
                  </select>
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
                <thead><tr><th>Source</th><th>Type</th><th>Format</th><th>Version</th><th>Status</th><th>Endpoints</th><th>Change Summary</th><th>Warnings</th><th>Imported By</th></tr></thead>
                <tbody>
                  {imports.map((imp) => (
                    <tr key={imp.id}>
                      <td>{imp.source_name}</td>
                      <td>{imp.source_type}</td>
                      <td>{imp.format_version}</td>
                        <td>{imp.collection_version_id || '-'}</td>
                        <td>{imp.sync_status}</td>
                      <td>{imp.total_endpoints}</td>
                        <td>{['added', 'removed', 'modified', 'parameter_changes', 'auth_changes'].reduce((sum, key) => {
                          const value = imp.change_summary?.[key];
                          return sum + (Array.isArray(value) ? value.length : 0);
                        }, 0)} changes</td>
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
              <select value={epCollectionFilter} onChange={(e) => setEpCollectionFilter(e.target.value)}>
                <option value="">All Collections</option>
                {[...imports].sort((a, b) => b.id - a.id).map((imp) => (
                  <option key={imp.id} value={imp.id}>{imp.source_name} ({imp.collection_version_id || imp.release_version})</option>
                ))}
              </select>
              <select value={epModuleFilter} onChange={(e) => setEpModuleFilter(e.target.value)}>
                <option value="">All Modules</option>
                {[...new Map(endpoints.map((ep) => [ep.module_id, ep])).values()].sort((a, b) => a.module_name.localeCompare(b.module_name)).map((ep) => (
                  <option key={ep.module_id} value={ep.module_id}>{ep.module_name}</option>
                ))}
              </select>
              <select value={epMethodFilter} onChange={(e) => setEpMethodFilter(e.target.value)}>
                <option value="">All Methods</option>
                {[...new Set(endpoints.map((ep) => ep.method))].sort().map((method) => (
                  <option key={method} value={method}>{method}</option>
                ))}
              </select>
              <select value={epAuthFilter} onChange={(e) => setEpAuthFilter(e.target.value)}>
                <option value="">All Authentication Types</option>
                {[...new Set(endpoints.map((ep) => ep.auth_type))].sort().map((auth) => (
                  <option key={auth} value={auth}>{auth}</option>
                ))}
              </select>
              <select value={epStatusFilter} onChange={(e) => setEpStatusFilter(e.target.value)}>
                <option value="">All Security Statuses</option>
                {[...new Set(endpoints.map((ep) => ep.security_status))].sort().map((status) => (
                  <option key={status} value={status}>{status}</option>
                ))}
              </select>
              <select value={epScanFilter} onChange={(e) => setEpScanFilter(e.target.value)}>
                <option value="">All Scan Statuses</option>
                {[...new Set(endpoints.map((ep) => ep.scan_status))].sort().map((status) => (
                  <option key={status} value={status}>{status}</option>
                ))}
              </select>
            </div>
            <table>
              <thead>
                <tr><th>Collection</th><th>Module</th><th>API Name</th><th>Method</th><th>Endpoint</th><th>Auth</th><th>Doc Sync</th><th>Security</th><th>Last Scan</th></tr>
              </thead>
              <tbody>
                {filteredEndpoints.map((ep) => (
                  <tr key={ep.id} onClick={() => setSelectedEndpoint(ep)} style={{ cursor: 'pointer' }}>
                    <td>{imports.find((imp) => imp.id === ep.import_id)?.source_name || 'Unassigned'}</td>
                    <td>{ep.module_name}</td>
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
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
                  <div><strong>Collection:</strong> {imports.find((imp) => imp.id === selectedEndpoint.import_id)?.source_name || 'Unassigned'}</div>
                  <div><strong>Version:</strong> {selectedEndpoint.release_version}</div>
                  <div><strong>Module:</strong> {selectedEndpoint.module_name}</div>
                  <div><strong>Authentication:</strong> {selectedEndpoint.auth_type}</div>
                  <div><strong>Request Type:</strong> {selectedEndpoint.request_type}</div>
                  <div><strong>Security Status:</strong> {selectedEndpoint.security_status}</div>
                </div>
                <div className="code-block">{JSON.stringify({
                  headers: selectedEndpoint.headers,
                  query_params: selectedEndpoint.query_params,
                  path_params: selectedEndpoint.path_params,
                  request_body: selectedEndpoint.request_body,
                  response_schemas: selectedEndpoint.response_schemas,
                  examples: selectedEndpoint.examples,
                }, null, 2)}</div>
              </div>
            )}
          </div>
        )}

        {tab === 'auth' && (
          <>
          <div className="grid-2">
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Authorized Target Environments</h3>
              <form onSubmit={handleCreateEnv} style={{ display: 'grid', gap: 8, marginBottom: 14 }}>
                <input required placeholder="Environment name (e.g. UAT Payment Gateway)" value={envName} onChange={(e) => setEnvName(e.target.value)} />
                <input required placeholder="Base URL" value={envUrl} onChange={(e) => setEnvUrl(e.target.value)} />
                <div style={{ display: 'flex', gap: 8 }}>
                  <select value={envType} onChange={(e) => {
                    setEnvType(e.target.value);
                    if (e.target.value === 'PROD') setEnvIsProd(true);
                  }}>
                    <option value="QA">QA</option><option value="UAT">UAT</option><option value="Staging">Staging</option><option value="Production">Production</option><option value="PROD">PROD</option>
                  </select>
                  <input type="number" min={1} max={50} value={envRps} onChange={(e) => setEnvRps(Number(e.target.value))} title="Rate limit RPS" />
                  <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                    <input type="checkbox" checked={envIsProd} onChange={(e) => setEnvIsProd(e.target.checked)} /> Production
                  </label>
                </div>
                <button className="btn btn-primary" type="submit">Register Environment</button>
              </form>
              <table>
                <thead><tr><th>Name</th><th>URL</th><th>Type</th><th>RPS</th><th>Status</th><th>Last Validation</th><th>Gate</th></tr></thead>
                <tbody>
                  {environments.map((env) => (
                    <tr key={env.id}>
                      <td>{env.name}</td>
                      <td><code>{env.base_url}</code></td>
                      <td>{env.env_type}</td>
                      <td>{env.rate_limit_rps}/s</td>
                      <td>{env.status}</td>
                      <td>{env.last_validation_at ? new Date(env.last_validation_at).toLocaleString() : 'Not Tested'}</td>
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
                <select value={authType} onChange={(e) => setAuthType(e.target.value)}>
                  <option value="bearer">Bearer Token</option>
                  <option value="oauth2">OAuth 2.0</option>
                  <option value="apikey">API Key</option>
                  <option value="basic">Basic Authentication</option>
                  <option value="jwt">JWT</option>
                </select>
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
          <div className="card" style={{ marginTop: 12 }}>
            <h3 style={{ marginTop: 0 }}>Per-API Authentication Mapping</h3>
            <table>
              <thead><tr><th>Collection</th><th>Module</th><th>API</th><th>Endpoint</th><th>Auth Type</th><th>Required</th><th>Configuration</th><th>Recommendation</th><th>Validation</th></tr></thead>
              <tbody>
                {authMappings.map((mapping) => (
                  <tr key={mapping.endpoint_id}>
                    <td>{mapping.collection}</td>
                    <td>{mapping.module}</td>
                    <td>{mapping.api_name}</td>
                    <td><code>{mapping.endpoint}</code></td>
                    <td>{mapping.authentication_type}</td>
                    <td>{mapping.authentication_required}</td>
                    <td>{mapping.configuration_status}</td>
                    <td>{mapping.recommendation}</td>
                    <td>{mapping.validation_status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </>
        )}

        {tab === 'tests' && (
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
              <div>
                <h3 style={{ margin: 0 }}>OWASP API Top 10 Security Test Cases (FR-005)</h3>
                <div style={{ fontSize: 12, color: 'var(--muted)' }}>Clearly separates Generated vs Executed vs QA Verified cases.</div>
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <button className="btn" onClick={() => handleExportTestCases('xlsx')}>Export Excel</button>
                <button className="btn" onClick={() => handleExportTestCases('csv')}>Export CSV</button>
                <button className="btn" onClick={() => handleExportTestCases('pdf')}>Export PDF</button>
                <button className="btn btn-primary" onClick={() => handleGenerateTests(tcModuleFilter || epModuleFilter || undefined, tcCollectionFilter || undefined)} disabled={busy}>
                  <Sparkles size={15} /> Generate AI Test Cases
                </button>
              </div>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
              <select value={tcCollectionFilter} onChange={(e) => setTcCollectionFilter(e.target.value)}>
                <option value="">All Collections</option>
                {imports.map((imp) => <option key={imp.id} value={imp.id}>{imp.source_name}</option>)}
              </select>
              <select value={tcModuleFilter} onChange={(e) => setTcModuleFilter(e.target.value)}>
                <option value="">All Modules</option>
                {[...new Map(endpoints.map((ep) => [ep.module_id, ep])).values()].map((ep) => (
                  <option key={ep.module_id} value={ep.module_id}>{ep.module_name}</option>
                ))}
              </select>
              <select value={tcCategoryFilter} onChange={(e) => setTcCategoryFilter(e.target.value)}>
                <option value="">All Categories</option>
                {[...new Set(testCases.map((tc) => tc.security_category))].sort().map((category) => (
                  <option key={category} value={category}>{category}</option>
                ))}
              </select>
              <select value={tcVerificationFilter} onChange={(e) => setTcVerificationFilter(e.target.value)}>
                <option value="">All Verification States</option>
                {['AI Generated', 'Pending Review', 'QA Reviewed', 'Verified', 'Approved', 'Executed', 'Passed', 'Failed', 'Not Applicable'].map((status) => (
                  <option key={status} value={status}>{status}</option>
                ))}
              </select>
              <select value={tcRiskFilter} onChange={(e) => setTcRiskFilter(e.target.value)}>
                <option value="">All Severities</option>
                {['Critical', 'High', 'Medium', 'Low', 'Informational'].map((risk) => (
                  <option key={risk} value={risk}>{risk}</option>
                ))}
              </select>
            </div>
            <table>
              <thead>
                <tr><th>ID</th><th>Collection</th><th>Module</th><th>API</th><th>OWASP Category</th><th>Scenario</th><th>Risk</th><th>State</th><th>Verification</th></tr>
              </thead>
              <tbody>
                {filteredTestCases.map((tc) => {
                  const ep = endpoints.find((endpoint) => endpoint.id === tc.endpoint_id);
                  return (
                  <tr key={tc.id} onClick={() => setSelectedTestCase(tc)} style={{ cursor: 'pointer' }}>
                    <td>{tc.test_case_code}</td>
                    <td>{imports.find((imp) => imp.id === ep?.import_id)?.source_name || '-'}</td>
                    <td>{ep?.module_name || '-'}</td>
                    <td>{tc.api_name}</td>
                    <td>{tc.security_category}</td>
                    <td>{tc.test_scenario}</td>
                    <td><span className={`badge sev-${tc.risk_level}`}>{tc.risk_level}</span></td>
                    <td>{tc.is_executed ? `Executed (${tc.execution_status})` : 'Generated (Not Executed)'}</td>
                    <td>
                      <button
                        className="btn"
                        onClick={async () => {
                          await apiFetch(`/test-cases/${tc.id}`, { method: 'PATCH', body: JSON.stringify({
                            is_verified: true,
                            verification_method: 'QA review against imported API documentation',
                            verification_remarks: tc.remarks || 'Reviewed by QA.',
                            ai_confidence: tc.ai_confidence,
                          }) });
                          await refreshAll();
                        }}
                      >
                        {tc.is_verified ? <CheckCircle2 size={14} color="#22c55e" /> : 'Mark Verified'}
                      </button>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
            {selectedTestCase && (
              <div className="card" style={{ marginTop: 12 }}>
                <h4 style={{ marginTop: 0 }}>Verification Details — {selectedTestCase.test_case_code}</h4>
                <div className="grid-2">
                  <div><strong>Status:</strong> {selectedTestCase.verification_status}</div>
                  <div><strong>Verified By:</strong> {selectedTestCase.verified_by || 'Not verified'}</div>
                  <div><strong>Verification Date:</strong> {selectedTestCase.verified_at ? new Date(selectedTestCase.verified_at).toLocaleString() : 'Not verified'}</div>
                  <div><strong>Verification Method:</strong> {selectedTestCase.verification_method || 'Not recorded'}</div>
                  <div><strong>Associated API:</strong> {selectedTestCase.api_name}</div>
                  <div><strong>AI Confidence:</strong> {selectedTestCase.ai_confidence === null ? 'Not available' : `${Math.round(selectedTestCase.ai_confidence * 100)}% (informational only)`}</div>
                </div>
                <p><strong>Remarks:</strong> {selectedTestCase.verification_remarks || 'No verification remarks.'}</p>
              </div>
            )}
          </div>
        )}

        {tab === 'recording' && (
          <>
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Web Application Recording</h3>
              <div className="banner-ok">
                Browser navigation and network activity are recorded only within the authorized target.
                Never enter real credentials or perform financial transactions in this recording session.
              </div>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', marginTop: 12 }}>
                <input
                  value={recordingUrl}
                  onChange={(e) => setRecordingUrl(e.target.value)}
                  placeholder="https://authorized-application.example"
                  style={{ minWidth: 320 }}
                />
                <input
                  value={recordingName}
                  onChange={(e) => setRecordingName(e.target.value)}
                  placeholder="Application name (optional)"
                />
                <select value={recordingEnvironment} onChange={(e) => setRecordingEnvironment(e.target.value as 'Development' | 'QA' | 'UAT' | 'PROD')}>
                  <option>Development</option>
                  <option>QA</option>
                  <option>UAT</option>
                  <option>PROD</option>
                </select>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <input type="checkbox" checked={recordingConsent} onChange={(e) => setRecordingConsent(e.target.checked)} />
                  I have permission to record this target
                </label>
                <button className="btn btn-primary" onClick={handleStartRecording} disabled={busy || recordingSession?.status === 'Recording'}>
                  <Play size={15} /> Record
                </button>
                <button className="btn" onClick={handleStopRecording} disabled={busy || recordingSession?.status !== 'Recording'}>
                  <Square size={15} /> STOP
                </button>
              </div>
              {recordingSession && (
                <div className="grid-2" style={{ marginTop: 16 }}>
                  <div><strong>Session:</strong> {recordingSession.recording_code}</div>
                  <div><strong>Status:</strong> {recordingSession.status}</div>
                  <div><strong>Pages:</strong> {recordingSession.pages_count}</div>
                  <div><strong>APIs:</strong> {recordingSession.apis_count}</div>
                </div>
              )}
            </div>

            <div className="grid-2">
              <div className="card">
                <h3>Recorded Pages</h3>
                <table className="table">
                  <thead><tr><th>Page / Module</th><th>URL</th></tr></thead>
                  <tbody>
                    {recordedPages.map((page) => (
                      <tr key={page.id}>
                        <td>{page.page_name}<br /><small>{page.module_name}</small></td>
                        <td>{page.url}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="card">
                <h3>Discovered APIs</h3>
                <table className="table">
                  <thead><tr><th>Method</th><th>Endpoint</th><th>Source Page</th></tr></thead>
                  <tbody>
                    {recordedApis.map((api) => (
                      <tr key={api.id}>
                        <td>{api.method}</td>
                        <td>{api.endpoint}</td>
                        <td>{api.source_page || 'Unassigned'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card">
              <button
                className="btn btn-primary"
                onClick={handleRecordingScan}
                disabled={busy || recordingSession?.status !== 'Stopped' || recordedApis.length === 0}
              >
                <Play size={15} /> Start Passive Security Scan
              </button>
              <div style={{ marginTop: 10, color: 'var(--muted)' }}>
                The scan requires a stopped recording and a recorded API inventory. Active scanning requires explicit approval in the scanner tab.
              </div>
              {recordingScan && (
                <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
                  <button className="btn" onClick={() => handleExportRecordingReport('pdf')}>
                    <Download size={15} /> Export PDF
                  </button>
                  <button className="btn" onClick={() => handleExportRecordingReport('docx')}>
                    <Download size={15} /> Export Word
                  </button>
                </div>
              )}
            </div>

            <div className="card">
              <h3>Previous Recording Sessions</h3>
              <table className="table">
                <thead><tr><th>Session</th><th>Application</th><th>Environment</th><th>Status</th><th>Pages / APIs</th></tr></thead>
                <tbody>
                  {recordingSessions.map((session) => (
                    <tr key={session.id}>
                      <td><button className="btn" onClick={() => loadRecordingDetails(session.id)}>{session.recording_code}</button></td>
                      <td>{session.application_name}</td>
                      <td>{session.environment}</td>
                      <td>{session.status}</td>
                      <td>{session.pages_count} / {session.apis_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === 'scanner' && (
          <>
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Launch Controlled Security Scan (FR-006 / Section 9)</h3>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                <select value={scanCollection} onChange={(e) => setScanCollection(e.target.value)}>
                  <option value="">All Collections</option>
                  {imports.map((imp) => <option key={imp.id} value={imp.id}>{imp.source_name}</option>)}
                </select>
                <select value={scanEnvId} onChange={(e) => setScanEnvId(Number(e.target.value))}>
                  {environments.map((env) => <option key={env.id} value={env.id}>{env.name} ({env.env_type})</option>)}
                </select>
                <select value={scanAuthId} onChange={(e) => setScanAuthId(Number(e.target.value))}>
                  {authProfiles.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                </select>
                <select value={scanModule} onChange={(e) => setScanModule(e.target.value)}>
                  <option value="">All Modules</option>
                  {[...new Map(endpoints.map((ep) => [ep.module_id, ep])).values()].map((ep) => (
                    <option key={ep.module_id} value={ep.module_id}>{ep.module_name}</option>
                  ))}
                </select>
                <select value={scanEndpoint} onChange={(e) => setScanEndpoint(e.target.value)}>
                  <option value="">All Endpoints</option>
                  {endpoints
                    .filter((ep) => !scanCollection || ep.import_id.toString() === scanCollection)
                    .filter((ep) => !scanModule || ep.module_id === scanModule)
                    .map((ep) => (
                      <option key={ep.id} value={ep.id}>{ep.method} {ep.path_template}</option>
                    ))}
                </select>
                <select value={scanMode} onChange={(e) => setScanMode(e.target.value as 'active' | 'passive')}>
                  <option value="active">Active Scan (Safe Limits)</option>
                  <option value="passive">Passive Scan Only</option>
                </select>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
                  <input type="checkbox" checked={useZap} onChange={(e) => setUseZap(e.target.checked)} /> Include OWASP ZAP Probe
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13, color: 'var(--high)' }}>
                  <input type="checkbox" checked={scanApproved} onChange={(e) => setScanApproved(e.target.checked)} />
                  I approve active scanning against the selected authorized target
                </label>
                <button className="btn btn-primary" onClick={handleLaunchScan} disabled={busy}>
                  <Play size={15} /> Start Approved Scan
                </button>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 12 }}>
                {scanCategories.map((category) => (
                  <button
                    key={category}
                    className="btn"
                    onClick={() => setScanCategories((current) => current.filter((item) => item !== category))}
                  >
                    {category} ×
                  </button>
                ))}
                {['Authentication', 'Authorization', 'Input Validation', 'API Configuration', 'Sensitive Data', 'Rate Limiting', 'Business Logic']
                  .filter((category) => !scanCategories.includes(category))
                  .map((category) => (
                    <button key={category} className="btn" onClick={() => setScanCategories((current) => [...current, category])}>
                      + {category}
                    </button>
                  ))}
              </div>
              <div className="banner-ok" style={{ marginTop: 12 }}>
                <strong>Scan Summary:</strong>{' '}
                Collection: {imports.find((imp) => imp.id.toString() === scanCollection)?.source_name || 'All collections'};{' '}
                Module: {[...new Map(endpoints.map((ep) => [ep.module_id, ep])).values()].find((ep) => ep.module_id === scanModule)?.module_name || 'All modules'};{' '}
                APIs: {scanEndpoint
                  ? endpoints.filter((ep) => ep.id.toString() === scanEndpoint).length
                  : endpoints.filter((ep) => (!scanCollection || ep.import_id.toString() === scanCollection) && (!scanModule || ep.module_id === scanModule)).length};{' '}
                Mode: {scanMode}; Categories: {scanCategories.join(', ') || 'None'};{' '}
                Target: {environments.find((env) => env.id === scanEnvId)?.name || 'Not selected'}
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
                        <button
                          className="btn"
                          style={{ marginLeft: 6 }}
                          onClick={async () => {
                            const res = await fetch(`/api/scans/${s.id}/export?fmt=pdf`, { headers: getActorHeaders() });
                            if (!res.ok) throw new Error('Failed to export PDF scan report');
                            const blob = await res.blob();
                            const url = URL.createObjectURL(blob);
                            const anchor = document.createElement('a');
                            anchor.href = url;
                            anchor.download = `${s.scan_code}_security_report.pdf`;
                            anchor.click();
                            URL.revokeObjectURL(url);
                          }}
                        >
                          PDF
                        </button>
                        <button
                          className="btn"
                          style={{ marginLeft: 6 }}
                          onClick={async () => {
                            const res = await fetch(`/api/scans/${s.id}/export?fmt=docx`, { headers: getActorHeaders() });
                            if (!res.ok) throw new Error('Failed to export Word scan report');
                            const blob = await res.blob();
                            const url = URL.createObjectURL(blob);
                            const anchor = document.createElement('a');
                            anchor.href = url;
                            anchor.download = `${s.scan_code}_security_report.docx`;
                            anchor.click();
                            URL.revokeObjectURL(url);
                          }}
                        >
                          Word
                        </button>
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
              <h3 style={{ marginTop: 0 }}>Vulnerability Findings ({filteredFindings.length})</h3>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
                <select value={findingCollectionFilter} onChange={(e) => setFindingCollectionFilter(e.target.value)}>
                  <option value="">All Collections</option>
                  {imports.map((imp) => <option key={imp.id} value={imp.source_name}>{imp.source_name}</option>)}
                </select>
                <select value={findingModuleFilter} onChange={(e) => setFindingModuleFilter(e.target.value)}>
                  <option value="">All Modules</option>
                  {[...new Map(endpoints.map((ep) => [ep.module_id, ep])).values()].map((ep) => (
                    <option key={ep.module_id} value={ep.module_id}>{ep.module_name}</option>
                  ))}
                </select>
                <select value={findingScanFilter} onChange={(e) => setFindingScanFilter(e.target.value)}>
                  <option value="">All Scans</option>
                  {scans.map((scan) => <option key={scan.id} value={scan.id}>{scan.scan_code}</option>)}
                </select>
                <select value={findingSeverityFilter} onChange={(e) => setFindingSeverityFilter(e.target.value)}>
                  <option value="">All Severities</option>
                  {['Critical', 'High', 'Medium', 'Low', 'Informational'].map((severity) => (
                    <option key={severity} value={severity}>{severity}</option>
                  ))}
                </select>
                <button className="btn" onClick={() => handleExportFindings('xlsx')}>Export Excel</button>
                <button className="btn" onClick={() => handleExportFindings('csv')}>Export CSV</button>
                <button className="btn" onClick={() => handleExportFindings('pdf')}>Export PDF</button>
              </div>
              <table>
                <thead><tr><th>ID</th><th>Collection / Version</th><th>Module</th><th>Severity</th><th>CVSS</th><th>Endpoint</th><th>Scan</th><th>Validation</th><th>Lifecycle</th></tr></thead>
                <tbody>
                  {filteredFindings.map((f) => (
                    <tr key={f.id} onClick={() => setSelectedFinding(f)} style={{ cursor: 'pointer' }}>
                      <td>{f.vuln_code}</td>
                      <td>{f.collection_name || '-'}<br /><small>{f.collection_version_id || f.release_version}</small></td>
                      <td>{endpoints.find((ep) => ep.id === f.endpoint_id)?.module_name || f.module_id}</td>
                      <td><span className={`badge sev-${f.severity}`}>{f.severity}</span></td>
                      <td>{f.cvss_score}</td>
                      <td><strong>{f.http_method}</strong> <code>{f.api_endpoint}</code></td>
                      <td>{scans.find((scan) => scan.id === f.scan_id)?.scan_code || f.scan_id}</td>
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
                  <p style={{ fontSize: 13 }}>
                    <strong>Collection:</strong> {selectedFinding.collection_name || '-'} ({selectedFinding.collection_version_id || selectedFinding.release_version}) |
                    <strong> Module:</strong> {endpoints.find((ep) => ep.id === selectedFinding.endpoint_id)?.module_name || selectedFinding.module_id} |
                    <strong> API:</strong> {selectedFinding.api_name || '-'} |
                    <strong> Scan:</strong> {selectedFinding.scan_id} |
                    <strong> Test Case:</strong> {selectedFinding.test_case_id || '-'}
                  </p>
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
          <>
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Security Reports</h3>
              <p style={{ color: 'var(--muted)', fontSize: 13 }}>
                Export collection, module, scan, release, vulnerability, retest, coverage, and historical security data.
              </p>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 8 }}>
                <button className="btn btn-primary" onClick={() => downloadReport('xlsx')}><Download size={15} /> Excel</button>
                <button className="btn btn-primary" onClick={() => downloadReport('html')}><Download size={15} /> HTML</button>
                <button className="btn" onClick={() => downloadReport('csv')}><Download size={15} /> CSV</button>
                <button className="btn" onClick={() => downloadReport('json')}><Download size={15} /> JSON</button>
              </div>
            </div>

            <div className="grid-2">
              <div className="card">
                <h3 style={{ marginTop: 0 }}>Jenkins Integration Guide</h3>
                <ol style={{ paddingLeft: 20, lineHeight: 1.8 }}>
                  <li>Install Jenkins, Python, GitHub access, OWASP ZAP (where used), and Jenkins pipeline plugins.</li>
                  <li>Store collections and documentation in GitHub with reports, scripts, requirements, and a Jenkinsfile.</li>
                  <li>Configure repository credentials and Jenkins Credentials for API authentication.</li>
                  <li>Configure environment ID, auth profile ID, collection/module scope, and report destination.</li>
                  <li>Run the pipeline manually, on schedule, for a release, or for selected modules.</li>
                  <li>Archive reports and notify QA and Development teams.</li>
                </ol>
                <h4>Pipeline Runner</h4>
                <div className="code-block">{`python scripts/jenkins_scan.py \\
  --api-url http://127.0.0.1:8082 \\
  --env-id 1 --auth-id 1 --collection-id 1 \\
  --module "Unassigned" --mode active --approved true \\
  --fail-on-critical ${gateCritical} --fail-on-high ${gateHigh} \\
  --report-dir reports`}</div>
              </div>
              <div className="card">
                <h3 style={{ marginTop: 0 }}>Security Gate Configuration</h3>
                <div style={{ display: 'grid', gap: 10 }}>
                  <label>Critical finding limit
                    <input type="number" min={0} value={gateCritical} onChange={(e) => setGateCritical(Number(e.target.value))} />
                  </label>
                  <label>High finding limit
                    <input type="number" min={0} value={gateHigh} onChange={(e) => setGateHigh(Number(e.target.value))} />
                  </label>
                </div>
                <ul style={{ lineHeight: 1.8 }}>
                  <li><strong>Critical:</strong> Block release recommendation.</li>
                  <li><strong>High:</strong> Require review and approval.</li>
                  <li><strong>Medium:</strong> Review by risk and business impact.</li>
                  <li><strong>Low:</strong> Track for remediation.</li>
                </ul>
                <div className="banner-error">
                  Pipeline success does not automatically approve a release. Authorized human acceptance remains required.
                </div>
              </div>
            </div>

            <div className="card">
              <h3 style={{ marginTop: 0 }}>Troubleshooting</h3>
              <ul>
                <li>Backend unreachable: verify <code>http://127.0.0.1:8082/api/health</code>.</li>
                <li>Environment blocked: configure an authorized QA/UAT environment and production approval where applicable.</li>
                <li>Authentication failed: use Jenkins Credentials and validate the auth profile before scanning.</li>
                <li>No reports: confirm report directory permissions and verify the scan completed.</li>
                <li>OWASP ZAP unavailable: use passive/custom checks and record ZAP status in execution logs.</li>
              </ul>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
