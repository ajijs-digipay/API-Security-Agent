import type { UserRole } from './types';

const API_BASE = '/api';

let currentRole: UserRole = 'QA Lead';
let currentUser = 'qa-lead';

export function setActorContext(user: string, role: UserRole) {
  currentUser = user;
  currentRole = role;
}

export function getActorHeaders(): Record<string, string> {
  return {
    'X-Digipay-User': currentUser,
    'X-Digipay-Role': currentRole,
  };
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set('X-Digipay-User', currentUser);
  headers.set('X-Digipay-Role', currentRole);
  if (!(init.body instanceof FormData) && !headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      detail = data.detail || detail;
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export async function downloadReport(fmt: 'xlsx' | 'csv' | 'json' | 'html', params: Record<string, string> = {}) {
  const qs = new URLSearchParams({ fmt, ...params }).toString();
  const res = await fetch(`${API_BASE}/reports/export?${qs}`, {
    headers: getActorHeaders(),
  });
  if (!res.ok) {
    throw new Error(`Failed to export ${fmt} report`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `digipay_security_report.${fmt}`;
  a.click();
  URL.revokeObjectURL(url);
}
