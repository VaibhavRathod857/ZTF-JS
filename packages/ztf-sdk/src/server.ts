/**
 * @ztfjs/sdk/server: Node-only helpers (HTTP clients for the PDS, policy files).
 */
import { readFile } from "node:fs/promises";
import type {
  AuditPage, AuditQuery, AuditStats, DecisionRequest, DecisionResponse, Policy, ZtfPolicyServiceConfig
} from "./types.js";
import {
  PdsAuthError, PdsInvalidResponseError, PdsUnavailableError, PolicyValidationError, ZtfConfigError, ZtfError
} from "./errors.js";
import { parsePolicyDocument } from "./policy.js";

export * from "./index.js";
import { SECURITY_RPC } from "./security.js";
import type { SecurityClient } from "./security.js";

const DEFAULT_TIMEOUT_MS = 2000;

function trimUrl(url: string): string {
  return url.replace(/\/+$/, "");
}

/** The only interface the PEP depends on; easy to stub in tests. */
export interface DecisionClient {
  decide(request: DecisionRequest): Promise<DecisionResponse>;
  reportAuthFailure?(event: { requestId: string; sourceIp?: string; principalId?: string }): Promise<void>;
}

function assertDecisionShape(body: unknown, requestId: string): DecisionResponse {
  const b = body as Partial<DecisionResponse> | null;
  if (
    !b || typeof b !== "object" ||
    (b.decision !== "ALLOW" && b.decision !== "DENY") ||
    typeof b.reasonCode !== "string" ||
    typeof b.policyVersion !== "string" ||
    !b.risk || typeof b.risk !== "object"
  ) {
    throw new PdsInvalidResponseError("Policy service returned a malformed decision");
  }
  if (b.requestId !== requestId) {
    throw new PdsInvalidResponseError("Policy service decision does not match the request");
  }
  return b as DecisionResponse;
}

interface HttpResult { status: number; ok: boolean; text: string }

/**
 * One HTTP call whose timeout covers the WHOLE exchange, including reading the response body.
 * (A server that sends headers and then stalls must not hang the caller.) Any transport failure,
 * timeout or oversized body becomes PdsUnavailableError.
 */
async function httpCall(url: string, init: RequestInit, timeoutMs: number): Promise<HttpResult> {
  const MAX_BODY = 1_000_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
    const text = await res.text();
    if (text.length > MAX_BODY) throw new PdsUnavailableError("Policy service response too large");
    return { status: res.status, ok: res.ok, text };
  } catch (err) {
    if (err instanceof PdsUnavailableError) throw err;
    const reason = controller.signal.aborted ? `timed out after ${timeoutMs}ms` : "connection failed";
    throw new PdsUnavailableError(`Policy service ${reason}`);
  } finally {
    clearTimeout(timer);
  }
}

/** Client used by the PEP. Any failure to obtain a well-formed decision throws. */
export class PdsClient implements DecisionClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;

  constructor(config: ZtfPolicyServiceConfig) {
    if (!config.policyServiceUrl) throw new ZtfConfigError("policyServiceUrl is required");
    if (!config.serviceApiKey) throw new ZtfConfigError("serviceApiKey is required");
    try {
      new URL(config.policyServiceUrl);
    } catch {
      throw new ZtfConfigError("policyServiceUrl is not a valid URL");
    }
    this.baseUrl = trimUrl(config.policyServiceUrl);
    this.apiKey = config.serviceApiKey;
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  async decide(request: DecisionRequest): Promise<DecisionResponse> {
    const res = await httpCall(
      `${this.baseUrl}/v1/decide`,
      {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${this.apiKey}` },
        body: JSON.stringify(request)
      },
      this.timeoutMs
    );
    if (res.status === 401 || res.status === 403) {
      throw new PdsAuthError("Policy service rejected the configured service credentials");
    }
    if (!res.ok) {
      throw new PdsUnavailableError(`Policy service responded with HTTP ${res.status}`);
    }
    let body: unknown;
    try {
      body = JSON.parse(res.text);
    } catch {
      throw new PdsInvalidResponseError("Policy service returned a non-JSON response");
    }
    return assertDecisionShape(body, request.requestId);
  }

  async reportAuthFailure(event: { requestId: string; sourceIp?: string; principalId?: string }): Promise<void> {
    const res = await httpCall(
      `${this.baseUrl}/v1/events`,
      {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${this.apiKey}` },
        body: JSON.stringify({ type: "auth_failure", ...event })
      },
      this.timeoutMs
    );
    if (!res.ok) throw new PdsUnavailableError(`Policy service responded with HTTP ${res.status}`);
  }
}

export interface PdsStatus {
  service: string;
  version: string;
  policyVersion: string;
  policyCount: number;
  enabledPolicyCount: number;
  cache: { enabled: boolean; status: string; ttlSeconds: number };
  audit: { store: string; status: string; mode: string; buffered: number };
  adminKeys: number;
  uptimeSeconds: number;
}

/** Typed client for the PDS administrative API (used by the CLI and available to integrators). */
export class PdsAdminClient {
  private readonly baseUrl: string;
  private readonly adminKey: string;
  private readonly timeoutMs: number;

  constructor(opts: { policyServiceUrl: string; adminKey: string; timeoutMs?: number }) {
    if (!opts.policyServiceUrl) throw new ZtfConfigError("policyServiceUrl is required");
    if (!opts.adminKey) throw new ZtfConfigError("adminKey is required");
    this.baseUrl = trimUrl(opts.policyServiceUrl);
    this.adminKey = opts.adminKey;
    this.timeoutMs = opts.timeoutMs ?? 5000;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await httpCall(
      `${this.baseUrl}${path}`,
      {
        method,
        headers: {
          authorization: `Bearer ${this.adminKey}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {})
        },
        body: body !== undefined ? JSON.stringify(body) : undefined
      },
      this.timeoutMs
    );
    let json: any = undefined;
    try { json = res.text ? JSON.parse(res.text) : undefined; } catch { /* non-JSON */ }
    if (!res.ok) {
      const code = json?.error?.code ?? "ZTF_INTERNAL";
      const message = json?.error?.message ?? `HTTP ${res.status}`;
      throw new ZtfError(code, message, res.status, json?.error?.details);
    }
    return json as T;
  }

  status(): Promise<PdsStatus> { return this.request("GET", "/admin/status"); }
  listPolicies(): Promise<{ policyVersion: string; policies: Policy[] }> { return this.request("GET", "/admin/policies"); }
  createPolicy(p: Policy): Promise<{ policyVersion: string; policy: Policy }> { return this.request("POST", "/admin/policies", p); }
  updatePolicy(id: string, p: Policy): Promise<{ policyVersion: string; policy: Policy }> {
    return this.request("PUT", `/admin/policies/${encodeURIComponent(id)}`, p);
  }
  setPolicyEnabled(id: string, enabled: boolean): Promise<{ policyVersion: string; policy: Policy }> {
    return this.request("PATCH", `/admin/policies/${encodeURIComponent(id)}/enabled`, { enabled });
  }
  deletePolicy(id: string): Promise<{ policyVersion: string }> {
    return this.request("DELETE", `/admin/policies/${encodeURIComponent(id)}`);
  }
  validatePolicy(p: unknown): Promise<{ valid: boolean; errors: string[] }> {
    return this.request("POST", "/admin/policies/validate", p);
  }
  audit(query: AuditQuery = {}): Promise<AuditPage> {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === "") continue;
      if (Array.isArray(v)) { if (v.length) params.set(k, v.join(",")); }
      else params.set(k, String(v));
    }
    const qs = params.toString();
    return this.request("GET", `/admin/audit${qs ? `?${qs}` : ""}`);
  }
  stats(windowMinutes = 60): Promise<AuditStats> { return this.request("GET", `/admin/stats?windowMinutes=${windowMinutes}`); }
}

/** Public health probes (no credentials needed). */
export async function probeReadiness(
  policyServiceUrl: string,
  timeoutMs = 3000
): Promise<{ httpStatus: number; body: any }> {
  const res = await httpCall(`${trimUrl(policyServiceUrl)}/readyz`, { method: "GET" }, timeoutMs);
  let body: unknown;
  try { body = JSON.parse(res.text); } catch { body = undefined; }
  return { httpStatus: res.status, body };
}

/** Read and validate a policy file from disk. Throws PolicyValidationError when invalid. */
export async function readPolicyFile(path: string): Promise<Policy[]> {
  const raw = await readFile(path, "utf8");
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch (err) {
    throw new PolicyValidationError(`${path}: invalid JSON (${(err as Error).message})`);
  }
  const result = parsePolicyDocument(json);
  if (!result.valid || !result.value) {
    throw new PolicyValidationError(`${path}: ${result.errors.length} validation error(s)`, result.errors);
  }
  return result.value;
}

/** Remote SecurityClient. Any transport failure throws, so callers fail closed. */
export function createPdsSecurityClient(config: ZtfPolicyServiceConfig): SecurityClient {
  if (!config.policyServiceUrl || !config.serviceApiKey) throw new ZtfConfigError("policyServiceUrl and serviceApiKey are required");
  const base = trimUrl(config.policyServiceUrl);
  const call = async (op: string, args: unknown[]) => {
    const res = await httpCall(`${base}/v1/security/${op}`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${config.serviceApiKey}` },
      body: JSON.stringify({ args })
    }, config.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    let json: any;
    try { json = JSON.parse(res.text); } catch { throw new PdsInvalidResponseError("Policy service returned a non-JSON response"); }
    if (!res.ok) {
      // A rejected service key is an infrastructure failure, not the end user's 401.
      if (json?.error?.code === "ZTF_AUTHENTICATION_REQUIRED") throw new PdsAuthError("Policy service rejected the service credentials");
      throw new ZtfError(json?.error?.code ?? "ZTF_SECURITY_UNAVAILABLE", json?.error?.message ?? `HTTP ${res.status}`, res.status);
    }
    return json.result;
  };
  return Object.fromEntries(SECURITY_RPC.map((op) => [op, (...args: unknown[]) => call(op, args)])) as unknown as SecurityClient;
}

/** Admin endpoints for sessions, devices and security status (CLI / automation). */
export async function securityAdminRequest<T = any>(
  opts: { policyServiceUrl: string; adminKey: string; timeoutMs?: number }, method: "GET" | "POST", path: string
): Promise<T> {
  const res = await httpCall(`${trimUrl(opts.policyServiceUrl)}/admin/security${path}`,
    { method, headers: { authorization: `Bearer ${opts.adminKey}` } }, opts.timeoutMs ?? 5000);
  let json: any;
  try { json = JSON.parse(res.text); } catch { json = undefined; }
  if (!res.ok || json === undefined) {
    throw new ZtfError(json?.error?.code ?? "ZTF_INTERNAL", json?.error?.message ?? `HTTP ${res.status}`, res.status);
  }
  return json as T;
}
