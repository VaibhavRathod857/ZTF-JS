import type { AuditPage, AuditQuery, AuditStats, DeviceInfo, ObservedUserDetail, ObservedUserSummary, Policy, SessionInfo } from "@ztfjs/sdk";

export interface PdsStatus {
  service: string; version: string; policyVersion: string; policyCount: number; enabledPolicyCount: number;
  cache: { enabled: boolean; status: string; ttlSeconds: number };
  audit: { store: string; status: string; mode: string; buffered: number };
  adminKeys: number; uptimeSeconds: number;
}
export interface Readiness { httpStatus: number; status: string; checks: Record<string, string> }
export interface SecurityStatus {
  store: string;
  storeUp: boolean;
  mfaConfigured: boolean;
  accountHashConfigured?: boolean;
  config: {
    idleTimeoutSeconds: number;
    absoluteTimeoutSeconds: number;
    maxConcurrentSessions: number;
    stepUpTtlSeconds: number;
    stepUpAt: "medium" | "high";
    freshLoginSeconds: number;
    stepUpGrantMode?: "optional" | "required";
    stepUpGrantTtlSeconds?: number;
    sensitiveActions?: Record<string, { requireStepUp?: boolean; points?: number }>;
    attempts: {
      windowSeconds: number;
      maxPerPair: number;
      maxPerAccount: number;
      maxPerIp: number;
      lockoutSeconds: number;
    };
  };
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: string[]) { super(message); }
}

const BASE = "/pds";
const KEY = "ztf.adminKey";

/** The key lives in sessionStorage only: it is gone when the tab closes. */
export const session = {
  get(): string | null { try { return sessionStorage.getItem(KEY); } catch { return null; } },
  set(k: string) { try { sessionStorage.setItem(KEY, k); } catch { /* storage blocked */ } },
  clear() { try { sessionStorage.removeItem(KEY); } catch { /* ignore */ } }
};

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(BASE + path, {
      method,
      headers: { authorization: `Bearer ${session.get() ?? ""}`, ...(body !== undefined ? { "content-type": "application/json" } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
  } catch {
    throw new ApiError(0, "NETWORK", "Cannot reach the policy service");
  }
  const text = await res.text();
  let json: any; try { json = text ? JSON.parse(text) : undefined; } catch { /* not json */ }
  if (!res.ok) {
    // A 5xx without our JSON error envelope came from a proxy/gateway, not the policy service.
    if (res.status >= 500 && !json?.error) throw new ApiError(res.status, "UPSTREAM", "Cannot reach the policy service");
    const d = json?.error?.details;
    throw new ApiError(res.status, json?.error?.code ?? "ERROR", json?.error?.message ?? `HTTP ${res.status}`, Array.isArray(d) ? d : undefined);
  }
  return json as T;
}

function qs(params: Record<string, string | number | boolean | undefined> = {}) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === "") continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export const api = {
  users: (q?: { q?: string; page?: number; pageSize?: number }) =>
    req<{ items: ObservedUserSummary[]; total: number; page: number; pageSize: number }>("GET", `/admin/security/users${qs(q)}`),
  user: (userId: string) =>
    req<ObservedUserDetail>("GET", `/admin/security/users/${encodeURIComponent(userId)}`),
  devices: (q?: { userId?: string; status?: string; suspicious?: string; q?: string; page?: number; pageSize?: number }) =>
    req<{ devices: DeviceInfo[]; total: number; page: number; pageSize: number }>("GET", `/admin/security/devices${qs(q)}`),
  sessions: (q?: { userId?: string; revoked?: string; deviceId?: string; q?: string; page?: number; pageSize?: number }) =>
    req<{ sessions: SessionInfo[]; total: number; page: number; pageSize: number }>("GET", `/admin/security/sessions${qs(q)}`),
  securityStatus: () => req<SecurityStatus>("GET", "/admin/security/status"),
  securityAction: (kind: "devices" | "sessions", id: string, action: "approve" | "revoke") =>
    req<unknown>("POST", `/admin/security/${kind}/${encodeURIComponent(id)}/${action}`),
  userSecurityAction: (userId: string, action: "revoke-sessions" | "reset-mfa") =>
    req<unknown>("POST", `/admin/security/users/${encodeURIComponent(userId)}/${action}`),
  status: () => req<PdsStatus>("GET", "/admin/status"),
  stats: (minutes: number) => req<AuditStats>("GET", `/admin/stats?windowMinutes=${minutes}`),
  policies: () => req<{ policyVersion: string; policies: Policy[] }>("GET", "/admin/policies"),
  validate: (p: unknown) => req<{ valid: boolean; errors: string[] }>("POST", "/admin/policies/validate", p),
  create: (p: unknown) => req<{ policy: Policy }>("POST", "/admin/policies", p),
  update: (id: string, p: unknown) => req<{ policy: Policy }>("PUT", `/admin/policies/${encodeURIComponent(id)}`, p),
  setEnabled: (id: string, enabled: boolean) => req<{ policy: Policy }>("PATCH", `/admin/policies/${encodeURIComponent(id)}/enabled`, { enabled }),
  remove: (id: string) => req<unknown>("DELETE", `/admin/policies/${encodeURIComponent(id)}`),
  audit: (q: AuditQuery) => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(q)) {
      if (v === undefined || v === "") continue;
      if (Array.isArray(v)) { if (v.length) p.set(k, v.join(",")); }
      else p.set(k, String(v));
    }
    return req<AuditPage>("GET", `/admin/audit?${p}`);
  },
  async readiness(): Promise<Readiness> {
    try {
      const res = await fetch(`${BASE}/readyz`);
      const j = await res.json();
      return { httpStatus: res.status, status: j.status, checks: j.checks ?? {} };
    } catch { throw new ApiError(0, "NETWORK", "Cannot reach the policy service"); }
  }
};
